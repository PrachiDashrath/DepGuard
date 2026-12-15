#!/usr/bin/env node
const fs=require("fs"),path=require("path"),{spawnSync}=require("child_process");
const {checkPackage}=require("../src/checks");
const {printResult}=require("../src/report");
const {loadPolicy}=require("../src/policy");
const cache=require("../src/cache");
const audit=require("../src/audit");
const {cyclonedx}=require("../src/sbom");
const {searchPackages}=require("../src/registry");
const {suggestForIntent}=require("../src/intent");
const {parseLockfile}=require("../src/lockfile");
const {htmlReport}=require("../src/html-report");
const {extractTargets,diffTargets,gitShowJson}=require("../src/diff");

function flags(argv){
  const out={_:[]}; for(let i=0;i<argv.length;i++){ const a=argv[i];
    if(["--for","--file","--sbom","--html","--lockfile","--base"].includes(a)) out[a.slice(2)]=argv[++i];
    else if(a.startsWith("--")) out[a.slice(2)]=true; else out._.push(a); } return out;
}
async function pool(items, size, fn){
  const out=new Array(items.length); let i=0;
  await Promise.all(Array.from({length:Math.min(size,items.length)},async ()=>{
    while(i<items.length){ const j=i++; out[j]=await fn(items[j]); }
  }));
  return out;
}
async function runCheck(name,args,policy,defaultDeep=false,defaultTransitive=true){
  const deep=args.deep===true?true:args["no-deep"]?false:args["adaptive-deep"]?"auto":defaultDeep;
  const transitive=args["no-transitive"]?false:defaultTransitive;
  const key=`${name}|for=${args.for||""}|deep=${deep}|trans=${transitive}`;
  if(!args["no-cache"]){ const hit=cache.get(key); if(hit) return {...hit,cached:true}; }
  const r=await checkPackage(name,{for:args.for,deep,transitive,policy});
  cache.set(key,r); return r;
}
const HELP=`
DepGuard — trust every dependency before it runs.
Pre-install intelligence: is it safe, is it real, and is it the RIGHT package?

Usage:
  depguard check <pkg>[@<version>] [--for "<what you need it for>"] [--deep] [--no-transitive] [--json] [--no-cache]
  depguard install <pkg...> [--for "<intent>"] [--no-transitive] [--force] [--dry-run]
  depguard scan [--file package.json] [--lockfile package-lock.json] [--base <git-ref>] [--deep] [--sbom sbom.json] [--html report.html] [--json]
  depguard suggest --for "<what you need>"        Find the right package first
  depguard init                                    Write a depguard.config.json policy
  depguard audit                                   Show recent verdicts
  depguard cache clear|stats
  depguard mcp                                     MCP server for AI agents (stdio)

Exit codes: 0 = ALLOW, 1 = BLOCK, 2 = WARN (check/scan only)
`;
async function main(){
  const args=flags(process.argv.slice(2)); const cmd=args._[0]; const policy=loadPolicy();
  if(!cmd||cmd==="help"||args.help){ console.log(HELP); return; }
  if(cmd==="mcp"){ require("../src/mcp-server").start(); return; }
  if(cmd==="init"){
    const f=path.join(process.cwd(),"depguard.config.json");
    fs.writeFileSync(f,JSON.stringify({warnScore:30,blockScore:60,denyInstallScripts:false,allow:[],block:[]},null,2)+"\n");
    console.log(`Policy written to ${f}`); return;
  }
  if(cmd==="cache"){ if(args._[1]==="clear"){cache.clear();console.log("Cache cleared.");} else console.log(cache.stats()); return; }
  if(cmd==="audit"){ const rows=audit.read(10); console.log(rows.length?rows.join("\n"):"No audit entries yet."); return; }
  if(cmd==="suggest"){
    if(!args.for){ console.error('Usage: depguard suggest --for "<what you need>"'); process.exitCode=2; return; }
    const known=suggestForIntent(args.for);
    console.log(`\nRight-package suggestions for: "${args.for}"`);
    if(known.length) console.log(`  Known-good: ${known.join(", ")}`);
    const found=await searchPackages(args.for,8);
    for(const p of found) console.log(`  - ${p.name}@${p.version} — ${p.description}`);
    console.log("\nRun `depguard check <name> --for \"...\"` to verify one before installing."); return;
  }
  if(cmd==="check"){
    const name=args._[1]; if(!name){ console.error("Usage: depguard check <pkg>"); process.exitCode=2; return; }
    const r=await runCheck(name,args,policy); audit.log([r],"check");
    if(args.json) console.log(JSON.stringify(r,null,2)); else printResult(r,{cached:!!r.cached});
    process.exitCode=r.verdict==="BLOCK"?1:r.verdict==="WARN"?2:0; return;
  }
  if(cmd==="install"){
    const pkgs=args._.slice(1); if(!pkgs.length){ console.error("Usage: depguard install <pkg...>"); process.exitCode=2; return; }
    const results=[];
    for(const p of pkgs){ const r=await runCheck(p,args,policy,"auto"); if(!args.json) printResult(r,{cached:!!r.cached}); results.push(r); }
    audit.log(results,"install");
    const blocked=results.filter(r=>r.verdict==="BLOCK");
    const warned=results.filter(r=>r.verdict==="WARN");
    if(blocked.length){ console.error(`\nBlocked: ${blocked.map(r=>r.name).join(", ")} — nothing was installed.`); process.exitCode=1; return; }
    if(warned.length && !args.force){ console.error(`\nWarning verdict for: ${warned.map(r=>r.name).join(", ")}. Re-run with --force if you trust them.`); process.exitCode=2; return; }
    if(args["dry-run"]){ console.log("\nDry run — all packages cleared, npm install was NOT run."); return; }
    console.log(`\nCleared. Running: npm install ${pkgs.join(" ")}`);
    const res=spawnSync("npm",["install",...pkgs],{stdio:"inherit",shell:process.platform==="win32"});
    process.exitCode=res.status||0; return;
  }
  if(cmd==="scan"){
    const file=args.file||"package.json";
    let pkg; try{ pkg=JSON.parse(fs.readFileSync(file,"utf8")); }catch(e){ console.error(`Cannot read ${file}`); process.exitCode=2; return; }
    const lockPath=args.lockfile||path.join(path.dirname(file)||".","package-lock.json");
    let lockJson=null;
    if(args.lockfile||fs.existsSync(lockPath)){
      try{ lockJson=JSON.parse(fs.readFileSync(lockPath,"utf8")); }
      catch(e){ if(args.lockfile){ console.error(`Cannot read lockfile ${lockPath}`); process.exitCode=2; return; } }
    }
    let {targets,fromLockfile}=extractTargets(pkg,lockJson);
    if(fromLockfile) console.log(`\nLockfile ${lockPath}: ${targets.length} packages including transitive dependencies.`);
    if(args.base){
      let basePkg=null,baseLock=null;
      try{
        basePkg=gitShowJson(args.base,file);
        if(args.lockfile||fs.existsSync(lockPath)) baseLock=gitShowJson(args.base,lockPath);
      }catch(e){ console.error(`Cannot read base ref '${args.base}': ${e.message}`); process.exitCode=2; return; }
      const baseTargets=basePkg?extractTargets(basePkg,baseLock).targets:[];
      targets=diffTargets(baseTargets,targets);
      console.log(`\nDiff against ${args.base}: ${targets.length} added/updated package(s).`);
    }
    console.log(`\nScanning ${targets.length} dependencies...`);
    const results=await pool(targets,5,t=>runCheck(t.spec,args,policy,"auto",!fromLockfile));
    for(const r of results) console.log(`  ${r.verdict.padEnd(5)} ${r.score.toString().padStart(3)}/100  ${r.name}@${r.version||""}`);
    if(results.length) audit.log(results,"scan");
    if(args.html){ fs.writeFileSync(args.html,htmlReport(results,`DepGuard scan — ${pkg.name||file}`)); console.log(`\nHTML report written to ${args.html}`); }
    if(args.sbom){ fs.writeFileSync(args.sbom,JSON.stringify(cyclonedx(results,pkg.name||"app"),null,2)+"\n"); console.log(`\nCycloneDX SBOM written to ${args.sbom}`); }
    if(args.json) console.log(JSON.stringify(results,null,2));
    const worst=results.some(r=>r.verdict==="BLOCK")?1:results.some(r=>r.verdict==="WARN")?2:0;
    console.log(`\nSummary: ${results.filter(r=>r.verdict==="ALLOW").length} allow, ${results.filter(r=>r.verdict==="WARN").length} warn, ${results.filter(r=>r.verdict==="BLOCK").length} block`);
    process.exitCode=worst; return;
  }
  console.error(`Unknown command: ${cmd}\n${HELP}`); process.exitCode=2;
}
main().catch(e=>{ console.error("DepGuard error:",e.message); process.exitCode=2; });

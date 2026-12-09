#!/usr/bin/env node
const fs=require("fs"),path=require("path"),{spawn,spawnSync}=require("child_process");
const {checkPackage}=require("../src/checks");
const {printResult}=require("../src/report");
const {loadPolicy}=require("../src/policy");
const cache=require("../src/cache");
const audit=require("../src/audit");
const {cyclonedx}=require("../src/sbom");
const {searchPackages}=require("../src/registry");
const {suggestForIntent}=require("../src/intent");
const {analyzePackage}=require("../src/analyzer");

function flags(argv){
  const out={_:[]}; for(let i=0;i<argv.length;i++){ const a=argv[i];
    if(["--for","--file","--sbom"].includes(a)) out[a.slice(2)]=argv[++i];
    else if(a.startsWith("--")) out[a.slice(2)]=true; else out._.push(a); } return out;
}
async function runCheck(name,args,policy){
  const key=`${name}|for=${args.for||""}|deep=${!!args.deep}`;
  if(!args["no-cache"]){ const hit=cache.get(key); if(hit) return {...hit,cached:true}; }
  const r=await checkPackage(name,{for:args.for,deep:args.deep,policy});
  cache.set(key,r); return r;
}
const HELP=`
DepGuard — trust every dependency before it runs.
Pre-install intelligence: is it safe, is it real, and is it the RIGHT package?

Usage:
  depguard check <pkg>[@<version>] [--for "<what you need it for>"] [--deep] [--json] [--no-cache]
  depguard install <pkg...> [--for "<intent>"] [--force] [--dry-run]
  depguard scan [--file package.json] [--sbom sbom.json] [--json]
  depguard suggest --for "<what you need>"        Find the right package first
  depguard init                                    Write a depguard.config.json policy
  depguard audit                                   Show recent verdicts
  depguard analyze <pkg> [--for "..."] [--json]    Ask the Analyzer (facts + plain explanation)
  depguard analyzer start                          Start the Python Analyzer server (port 8787)
  depguard cache clear|stats

Exit codes: 0 = ALLOW, 1 = BLOCK, 2 = WARN (check/scan only)
`;
async function main(){
  const args=flags(process.argv.slice(2)); const cmd=args._[0]; const policy=loadPolicy();
  if(!cmd||cmd==="help"||args.help){ console.log(HELP); return; }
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
  if(cmd==="analyze"){
    const name=args._[1]; if(!name){ console.error("Usage: depguard analyze <pkg>"); process.exitCode=2; return; }
    const r=await analyzePackage(name,{for:args.for,policy});
    if(args.json){ console.log(JSON.stringify(r,null,2)); }
    else{
      printResult(r);
      console.log(`\nAnalyzer: ${r.explanation}`);
      console.log(`Risk summary: ${r.riskSummary}`);
      for(const recommendation of r.recommendations) console.log(`Recommendation: ${recommendation}`);
      if(r.facts.cves.length) console.log(`CVEs: ${r.facts.cves.map(c=>c.id).join(", ")}`);
      console.log(`AI explanation: ${r.aiUsed?"Gemini (key on Analyzer side only)":"off — local explanation, no key needed"}`);
    }
    audit.log([r],"analyze"); process.exitCode=r.verdict==="BLOCK"?1:r.verdict==="WARN"?2:0; return;
  }
  if(cmd==="analyzer"){
    if(args._[1]==="start"){
      const script=path.join(__dirname,"..","agent","server.py");
      const python=process.env.PYTHON||(process.platform==="win32"?"python":"python3");
      console.log("Starting the Python Analyzer server...");
      const child=spawn(python,[script],{stdio:"inherit"});
      child.on("error",e=>{ console.error(`Cannot start Python Analyzer: ${e.message}`); process.exitCode=2; });
      child.on("exit",code=>{ process.exitCode=code??1; });
      return;
    }
    console.error("Usage: depguard analyzer start"); process.exitCode=2; return;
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
    for(const p of pkgs){ const r=await runCheck(p,args,policy); if(!args.json) printResult(r,{cached:!!r.cached}); results.push(r); }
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
    const deps={...(pkg.dependencies||{}),...(pkg.devDependencies||{})};
    const names=Object.keys(deps); console.log(`\nScanning ${names.length} dependencies from ${file}...`);
    const results=[];
    for(const n of names){ const r=await runCheck(`${n}@${String(deps[n]).replace(/^[\^~>=<\s]+/,"")}`,args,policy); results.push(r); console.log(`  ${r.verdict.padEnd(5)} ${r.score.toString().padStart(3)}/100  ${r.name}@${r.version||deps[n]}`); }
    audit.log(results,"scan");
    if(args.sbom){ fs.writeFileSync(args.sbom,JSON.stringify(cyclonedx(results,pkg.name||"app"),null,2)+"\n"); console.log(`\nCycloneDX SBOM written to ${args.sbom}`); }
    if(args.json) console.log(JSON.stringify(results,null,2));
    const worst=results.some(r=>r.verdict==="BLOCK")?1:results.some(r=>r.verdict==="WARN")?2:0;
    console.log(`\nSummary: ${results.filter(r=>r.verdict==="ALLOW").length} allow, ${results.filter(r=>r.verdict==="WARN").length} warn, ${results.filter(r=>r.verdict==="BLOCK").length} block`);
    process.exitCode=worst; return;
  }
  console.error(`Unknown command: ${cmd}\n${HELP}`); process.exitCode=2;
}
main().catch(e=>{ console.error("DepGuard error:",e.message); process.exitCode=2; });

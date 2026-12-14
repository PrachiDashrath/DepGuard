
// DepGuard Guard — sits in front of the real npm.
// Plain `npm install <pkg>` (including copy-pasted AI suggestions) is checked
// FIRST. BLOCK = real npm never runs. Everything else passes straight through.
const {spawnSync}=require("child_process");
const fs=require("fs");
const {checkPackage}=require("./checks");
const {loadPolicy}=require("./policy");
const audit=require("./audit");

const INSTALL_CMDS=new Set(["install","i","add","in","ins","inst","ci","install-ci-test"]);
const VALUE_FLAGS=new Set(["--registry","--prefix","--cache","--userconfig","--loglevel","--tag","--workspace","-w","--proxy","--https-proxy"]);

function packageArgs(args){
  const out=[]; let skip=false;
  for(const a of args.slice(1)){
    if(skip){ skip=false; continue; }
    if(VALUE_FLAGS.has(a)){ skip=true; continue; }
    if(a.startsWith("-")) continue;
    out.push(a);
  } return out;
}
function shouldBlockInstall(results, force=false){
  return results.some(r=>r.verdict==="BLOCK") || (!force && results.some(r=>r.verdict==="WARN"));
}
async function main(){
  const args=process.argv.slice(2);
  const realNpm=process.env.DEPGUARD_REAL_NPM;
  if(!realNpm){ console.error("DepGuard guard: DEPGUARD_REAL_NPM is not set. Run the enable script again."); process.exit(2); }
  let real=realNpm;
  if(process.platform==="win32" && !/\.(cmd|bat|exe)$/i.test(real) && fs.existsSync(real+".cmd")) real=real+".cmd";
  const quoted=/\s/.test(real) && !real.startsWith('"') ? `"${real}"` : real;
  const runReal=()=>{ const r=spawnSync(quoted,args,{stdio:"inherit",shell:true}); process.exit(r.status??0); };

  if(!INSTALL_CMDS.has(args[0]||"")) return runReal();           // not an install: untouched
  const pkgs=packageArgs(args);
  const policy=loadPolicy();

  if(!pkgs.length){ // bare `npm install` / `npm ci`: guard the whole package.json instead
    if(!fs.existsSync("package.json")) return runReal();
    const pkg=JSON.parse(fs.readFileSync("package.json","utf8"));
    const deps=Object.keys({...(pkg.dependencies||{}),...(pkg.devDependencies||{}),...(pkg.optionalDependencies||{})});
    if(!deps.length) return runReal();
    console.log(`DepGuard guard: checking ${deps.length} dependencies from package.json before npm runs...`);
    const results=[];
    for(const d of deps){ const r=await checkPackage(d,{policy}); results.push(r);
      if(r.verdict!=="ALLOW") console.log(`  ${r.verdict} ${r.score}/100  ${d} — ${r.findings.find(f=>f.level==="block"||f.level==="warn")?.message||""}`); }
    audit.log(results,"guard-scan");
    if(shouldBlockInstall(results,args.includes("--force"))){
      const blocked=results.some(r=>r.verdict==="BLOCK");
      console.error(`DepGuard guard: ${blocked?"a dependency is BLOCKED":"a dependency has a WARN verdict"}. npm was NOT run.${blocked?"":" Re-run with --force if you trust these packages."}`);
      process.exit(blocked?1:2);
    }
    console.log("DepGuard guard: no blocks. Handing over to npm.");
    return runReal();
  }

  const results=[];
  for(const p of pkgs){ const r=await checkPackage(p,{policy}); results.push(r);
    console.log(`DepGuard guard: ${r.verdict} ${r.score}/100  ${r.name}${r.version?"@"+r.version:""}${r.verdict!=="ALLOW"?" — "+(r.findings.find(f=>f.level==="block"||f.level==="warn")?.message||""):""}`); }
  audit.log(results,"guard-install");
  if(shouldBlockInstall(results,args.includes("--force"))){
    const blocked=results.some(r=>r.verdict==="BLOCK");
    console.error(`DepGuard guard: ${blocked?"BLOCKED":"WARN verdict requires confirmation"}. npm was NOT run, nothing was installed.${blocked?"":" Re-run with --force if you trust these packages."}`);
    process.exit(blocked?1:2);
  }
  if(results.some(r=>r.verdict==="WARN")) console.log("DepGuard guard: WARN overridden with --force; proceeding.");
  return runReal();
}
if(require.main===module) main().catch(e=>{ console.error("DepGuard guard error:",e.message); process.exit(2); });
module.exports={packageArgs,INSTALL_CMDS,shouldBlockInstall};

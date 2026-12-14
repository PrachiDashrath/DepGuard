const path=require("path");
const {execFileSync}=require("child_process");
const {parseLockfile}=require("./lockfile");

function cleanVersion(raw){
  return String(raw||"").replace(/^[\^~>=<\s]+/,"");
}

function extractTargets(pkgJson, lockJson){
  const deps={...(pkgJson?.dependencies||{}),...(pkgJson?.devDependencies||{}),...(pkgJson?.optionalDependencies||{})};
  const direct=Object.keys(deps).map(n=>{
    const v=cleanVersion(deps[n]);
    return {name:n,version:v,spec:`${n}@${v}`};
  });
  if(lockJson){
    const locked=parseLockfile(lockJson);
    if(locked.length){
      const lockTargets=locked.map(d=>({name:d.name,version:d.version,spec:`${d.name}@${d.version}`}));
      const lockNames=new Set(lockTargets.map(t=>t.name));
      const missingFromLock=direct.filter(d=>!lockNames.has(d.name));
      return {
        targets: [...lockTargets,...missingFromLock],
        fromLockfile: true
      };
    }
  }
  return {
    targets: direct,
    fromLockfile: false
  };
}

function diffTargets(baseTargets, headTargets){
  const baseSpecs=new Set(baseTargets.map(t=>t.spec));
  return headTargets.filter(t=>!baseSpecs.has(t.spec));
}

function gitShowJson(ref, filePath, cwd=process.cwd()){
  const top=execFileSync("git",["rev-parse","--show-toplevel"],{cwd,encoding:"utf8",stdio:["pipe","pipe","pipe"]}).trim();
  execFileSync("git",["rev-parse","--verify",`${ref}^{commit}`],{cwd:top,encoding:"utf8",stdio:["pipe","pipe","pipe"]});
  const abs=path.resolve(cwd,filePath);
  const rel=path.relative(top,abs).split(path.sep).join("/");
  if(rel.startsWith("..")) throw new Error(`File '${filePath}' is outside the git repository`);
  try{
    const raw=execFileSync("git",["show",`${ref}:${rel}`],{cwd:top,encoding:"utf8",stdio:["pipe","pipe","pipe"]});
    return JSON.parse(raw);
  }catch{
    return null;
  }
}

module.exports={extractTargets,diffTargets,gitShowJson,cleanVersion};
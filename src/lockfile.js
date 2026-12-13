
// Read package-lock.json (lockfile v2/v3 "packages", or v1 "dependencies")
// and return every unique name@version, including transitive dependencies.
function parseLockfile(lock){
  const out=new Map();
  const add=(name,version)=>{ if(name&&version) out.set(`${name}@${version}`,{name,version}); };
  if(lock?.packages){
    for(const [path,info] of Object.entries(lock.packages)){
      if(!path) continue; // root project entry
      const marker="node_modules/"; const i=path.lastIndexOf(marker);
      if(i<0) continue;
      add(path.slice(i+marker.length), info?.version);
    }
  }
  const walk=(deps)=>{ for(const [name,info] of Object.entries(deps||{})){ add(name,info?.version); walk(info?.dependencies); } };
  if(!out.size) walk(lock?.dependencies);
  return [...out.values()].sort((a,b)=>a.name.localeCompare(b.name));
}
module.exports={parseLockfile};

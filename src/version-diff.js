
// Version-diff takeover check: compare the requested version with the one
// published just before it. Account takeovers (chalk/debug, Sep 2025) show up
// as: a new publisher, a brand-new install script, or a changed repository.
const HOOKS=["preinstall","install","postinstall","prepare"];
function publisher(v){ return v?._npmUser?.name||v?._npmUser?.email||null; }
function repoUrl(v){ const r=v?.repository; return typeof r==="string"?r:r?.url||null; }
function diffVersions(prev, curr){
  const findings=[]; if(!prev||!curr) return findings;
  const add=(level,code,points,message)=>findings.push({level,code,points,message});
  const pPub=publisher(prev), cPub=publisher(curr);
  if(pPub&&cPub&&pPub!==cPub) add("warn","PUBLISHER_CHANGED",25,
    `Publisher changed since the previous version (${pPub} -> ${cPub}) — possible maintainer takeover, verify before installing`);
  const prevHooks=HOOKS.filter(h=>prev.scripts?.[h]);
  const newHooks=HOOKS.filter(h=>curr.scripts?.[h]&&!prev.scripts?.[h]);
  for(const h of newHooks) add("warn","NEW_INSTALL_SCRIPT",30,
    `This version added a new '${h}' install script that the previous version did not have: ${String(curr.scripts[h]).slice(0,120)}`);
  const pRepo=repoUrl(prev), cRepo=repoUrl(curr);
  if(pRepo&&cRepo&&pRepo!==cRepo) add("warn","REPO_CHANGED",15,
    `Source repository changed since the previous version (${pRepo} -> ${cRepo})`);
  if(!findings.length) add("ok","VERSION_DIFF_CLEAN",0,
    `No publisher, install-script or repository change vs previous version ${prev.version||""}`.trim());
  return findings;
}
function previousVersion(meta, version){
  const times=meta?.time||{}; const versions=Object.keys(meta?.versions||{});
  const published=versions.filter(v=>times[v]).sort((a,b)=>new Date(times[a])-new Date(times[b]));
  const i=published.indexOf(version);
  return i>0 ? meta.versions[published[i-1]] : null;
}
module.exports={diffVersions,previousVersion};

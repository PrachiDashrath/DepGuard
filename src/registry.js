
const REG="https://registry.npmjs.org";
async function fetchJson(url, opts={}){
  const r=await fetch(url,{headers:{"accept":"application/json","user-agent":"depguard/0.1.0"},...opts});
  if(r.status===404) return null;
  if(!r.ok) throw new Error(`Registry/OSV request failed: ${r.status} ${url}`);
  return r.json();
}
async function getPackage(name){
  return fetchJson(`${REG}/${encodeURIComponent(name).replace("%40","@")}`);
  // scoped names: encodeURIComponent handles slash; npm accepts %2F too
}
async function getDownloads(name){
  try{ const d=await fetchJson(`https://api.npmjs.org/downloads/point/last-week/${encodeURIComponent(name)}`); return d?d.downloads:null; }catch{ return null; }
}
async function searchPackages(query, size=10){
  const d=await fetchJson(`${REG}/-/v1/search?text=${encodeURIComponent(query)}&size=${size}`);
  return d?d.objects.map(o=>({name:o.package.name,description:o.package.description||"",version:o.package.version,links:o.package.links,score:o.score.final})):[]; 
}
async function queryOSV(name, version){
  try{
    const r=await fetch("https://api.osv.dev/v1/query",{method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({package:{name,ecosystem:"npm"},version})});
    if(!r.ok) return [];
    const d=await r.json(); return d.vulns||[];
  }catch{ return []; }
}
module.exports={getPackage,getDownloads,searchPackages,queryOSV};

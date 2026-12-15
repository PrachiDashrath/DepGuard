
const REG="https://registry.npmjs.org";
async function fetchJson(url, opts={}, retries=2){
  let lastErr;
  for(let attempt=0;attempt<=retries;attempt++){
    try{
      const r=await fetch(url,{headers:{"accept":"application/json","user-agent":"depguard/0.2.0"},...opts});
      if(r.status===404) return null;
      if(r.ok) return r.json();
      lastErr=new Error(`Registry/OSV request failed: ${r.status} ${url}`);
      if(r.status<500 && r.status!==429) throw lastErr;
    }catch(e){
      lastErr=e;
      if(e.message && /request failed: 4\d\d/.test(e.message) && !/429/.test(e.message)) throw e;
    }
    if(attempt<retries) await new Promise(res=>setTimeout(res,200*(attempt+1)));
  }
  throw lastErr;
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
async function queryOSVBatch(packages){
  if(!packages.length) return [];
  try{
    const queries=packages.map(p=>({package:{name:p.name,ecosystem:"npm"},version:p.version}));
    const r=await fetch("https://api.osv.dev/v1/querybatch",{method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({queries})});
    if(!r.ok) return packages.map(()=>[]);
    const d=await r.json();
    const results=Array.isArray(d.results)?d.results:[];
    return packages.map((_,i)=>results[i]?.vulns||[]);
  }catch{ return packages.map(()=>[]); }
}
module.exports={getPackage,getDownloads,searchPackages,queryOSV,queryOSVBatch};

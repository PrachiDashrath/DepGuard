
function cyclonedx(results, appName="depguard-scan"){
  return {bomFormat:"CycloneDX",specVersion:"1.5",version:1,
    metadata:{timestamp:new Date().toISOString(),tools:[{vendor:"DepGuard",name:"depguard",version:"0.1.0"}],
      component:{type:"application",name:appName}},
    components:results.filter(r=>r.version).map(r=>({type:"library",name:r.name,version:r.version,
      purl:`pkg:npm/${encodeURIComponent(r.name)}@${r.version}`,
      properties:[{name:"depguard:verdict",value:r.verdict},{name:"depguard:riskScore",value:String(r.score)}]}))};
}
module.exports={cyclonedx};


const fs=require("fs"),path=require("path");
const DEFAULTS={warnScore:30,blockScore:60,denyInstallScripts:false,allow:[],block:[]};
function loadPolicy(cwd=process.cwd()){
  const f=path.join(cwd,"depguard.config.json");
  try{ return {...DEFAULTS,...JSON.parse(fs.readFileSync(f,"utf8")),file:f}; }catch{ return {...DEFAULTS,file:null}; }
}
module.exports={loadPolicy,DEFAULTS};

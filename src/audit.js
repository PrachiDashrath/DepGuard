
const fs=require("fs"),os=require("os"),path=require("path");
function log(results, action){
  const dir=path.join(os.homedir(),".depguard"); fs.mkdirSync(dir,{recursive:true});
  const line=JSON.stringify({at:new Date().toISOString(),action,results:results.map(r=>({name:r.name,version:r.version,verdict:r.verdict,score:r.score}))})+"\n";
  fs.appendFileSync(path.join(dir,"audit.log.jsonl"),line);
}
function read(n=10){
  try{ return fs.readFileSync(path.join(os.homedir(),".depguard","audit.log.jsonl"),"utf8").trim().split("\n").slice(-n); }catch{ return []; }
}
module.exports={log,read};

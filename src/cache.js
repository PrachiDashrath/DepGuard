
const fs=require("fs"),os=require("os"),path=require("path");
const dir=path.join(os.homedir(),".depguard"); const file=path.join(dir,"cache.json");
const TTL=24*60*60*1000;
function load(){ try{return JSON.parse(fs.readFileSync(file,"utf8"));}catch{return {};} }
function get(key){ const c=load()[key]; if(!c) return null; if(Date.now()-c.at>TTL) return null; return c.result; }
function set(key,result){ fs.mkdirSync(dir,{recursive:true}); const all=load(); all[key]={at:Date.now(),result}; fs.writeFileSync(file,JSON.stringify(all,null,2)); }
function clear(){ try{fs.unlinkSync(file);}catch{} }
function stats(){ const all=load(); return {entries:Object.keys(all).length,file}; }
module.exports={get,set,clear,stats,TTL};


// Deep mode: download the tarball and STATICALLY scan it. Package code is never executed.
const zlib=require("zlib");
const PATTERNS=[
  [/\.ssh|\.aws|id_rsa|\.npmrc/, "reads SSH / cloud / npm credentials", 50],
  [/process\.env\.[A-Z_]*(TOKEN|KEY|SECRET|PASSWORD)/, "reads secret environment variables", 30],
  [/\beval\s*\(|new Function\s*\(/, "uses eval / dynamic code execution", 30],
  [/child_process|execSync|spawnSync/, "spawns shell processes", 20],
  [/https?:\/\/\d{1,3}(\.\d{1,3}){3}/, "contacts a raw IP address", 30],
  [/base64.{0,40}(exec|eval|Function)/i, "decodes base64 into execution", 40],
];
function parseTar(buf){
  const files=[]; let off=0;
  while(off+512<=buf.length){
    const name=buf.subarray(off,off+100).toString("utf8").replace(/\0.*$/s,"");
    if(!name) break;
    const size=parseInt(buf.subarray(off+124,off+136).toString("utf8").replace(/\0.*$/s,"").trim()||"0",8);
    const type=buf[off+156];
    const data=buf.subarray(off+512,off+512+size);
    if(type===53||type===0||type===48) files.push({name,data}); // '5'=dir skip, 0/'0'=file
    off+=512+Math.ceil(size/512)*512;
  } return files;
}
async function deepScan(meta){
  const url=meta.dist && meta.dist.tarball; if(!url) return [];
  const r=await fetch(url); if(!r.ok) return [{level:"warn",code:"DEEP_FETCH",points:5,message:`Deep scan could not fetch tarball (${r.status})`}];
  const gz=Buffer.from(await r.arrayBuffer());
  let tar; try{ tar=zlib.gunzipSync(gz); }catch{ return [{level:"warn",code:"DEEP_UNZIP",points:5,message:"Deep scan could not unpack tarball"}]; }
  const findings=[]; const seen=new Set(); let scanned=0;
  for(const f of parseTar(tar)){
    if(scanned>300) break;
    if(!/\.(js|cjs|mjs|sh|json)$/.test(f.name) || f.data.length>1024*1024) continue;
    scanned++; const text=f.data.toString("utf8");
    for(const [re,label,pts] of PATTERNS){
      if(re.test(text) && !seen.has(label)){ seen.add(label);
        findings.push({level:pts>=40?"block":"warn",code:"DEEP_PATTERN",points:pts,message:`Deep scan: ${label} (in ${f.name.replace(/^package\//,"")})`}); }
    }
  }
  if(!findings.length) findings.push({level:"ok",code:"DEEP_CLEAN",points:0,message:`Deep scan: ${scanned} files statically scanned, no high-risk patterns found`});
  return findings;
}
module.exports={deepScan,parseTar,PATTERNS};

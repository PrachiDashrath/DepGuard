// Transport for the separately deployed Python analyzer.
const fs=require("fs");
const path=require("path");

function loadClientConfig(){
  const file=path.join(__dirname,"..","agent",".env");
  let contents;
  try{ contents=fs.readFileSync(file,"utf8"); }
  catch(error){
    if(error.code==="ENOENT") return;
    throw error;
  }
  for(const line of contents.split(/\r?\n/)){
    const match=line.match(/^\s*(?:export\s+)?(DEPGUARD_ANALYZER_URL|DEPGUARD_ANALYZER_TOKEN)\s*=\s*(.*?)\s*$/);
    if(!match||process.env[match[1]]) continue;
    let value=match[2];
    if(value.length>=2&&value[0]===value[value.length-1]&&(value[0]==="'"||value[0]==='"')) value=value.slice(1,-1);
    else value=value.replace(/\s+#.*$/,"");
    process.env[match[1]]=value;
  }
}

loadClientConfig();

async function askAnalyzer(payload){
  const base=process.env.DEPGUARD_ANALYZER_URL;
  if(!base){
    console.warn("DEPGUARD_ANALYZER_URL is not set; using local assessment.");
    return null;
  }
  try{
    const headers={"content-type":"application/json"};
    if(process.env.DEPGUARD_ANALYZER_TOKEN) headers.authorization=`Bearer ${process.env.DEPGUARD_ANALYZER_TOKEN}`;
    const res=await fetch(`${base.replace(/\/$/,"")}/analyze`,
      {method:"POST",headers,body:JSON.stringify(payload),signal:AbortSignal.timeout(55000)});
    if(!res.ok){
      console.warn(`DepGuard Analyzer returned HTTP ${res.status}; using local assessment.`);
      return null;
    }
    const result=await res.json();
    const expected=payload.assessment;
    if(result.name!==payload.name || result.verdict!==expected.verdict || result.score!==expected.score ||
       !Array.isArray(result.findings) || !Array.isArray(result.recommendations) ||
       typeof result.explanation!=="string"){
      console.warn("DepGuard Analyzer returned an invalid response; using local assessment.");
      return null;
    }
    return result;
  }catch{
    console.warn("DepGuard Analyzer is unavailable; using local assessment.");
    return null;
  }
}
module.exports={askAnalyzer};

// Collect the local assessment and public npm/OSV context, then ask the remote
// analyzer for a structured explanation. The deterministic assessment remains
// authoritative if the service is not configured or cannot be reached.
const {checkPackage}=require("./checks");
const {askAnalyzer}=require("./analyzer-client");

function plainExplanation(r){
  const blocks=r.findings.filter(f=>f.level==="block");
  const warns=r.findings.filter(f=>f.level==="warn");
  if(r.verdict==="BLOCK"){
    const why=blocks[0]?.message||warns[0]?.message||"It failed a safety check.";
    return `Blocked: ${why} In simple words — this package looks fake, dangerous, or not the real one, so installing it is not safe.`;
  }
  if(r.verdict==="WARN"){
    const why=warns[0]?.message||"Something about it is worth a second look.";
    return `Warning: ${why} In simple words — it is probably not dangerous, but check it is the package you actually wanted before you use it.`;
  }
  return "Safe to install: no known problems were found by the available checks.";
}

async function analyzePackage(name, opts={}){
  const result=await checkPackage(name,{for:opts.for,deep:!!opts.deep,policy:opts.policy,includeContext:true});
  const context=result.analysisContext||{metadata:{},registry:{},vulnerabilities:[]};
  const facts={...context.metadata,...context.registry,cves:context.vulnerabilities};
  const payload={
    name:result.name,
    intent:opts.for||null,
    metadata:context.metadata,
    registry:context.registry,
    vulnerabilities:context.vulnerabilities,
    assessment:{
      version:result.version||null,
      score:result.score,
      verdict:result.verdict,
      findings:result.findings,
      alternatives:result.alternatives,
      checkedAt:result.checkedAt
    }
  };
  const remote=await askAnalyzer(payload);
  if(remote) return {...remote,facts,source:"analyzer",viaAnalyzer:true};

  return {
    source:"local-analyzer",
    name:result.name,
    version:result.version,
    score:result.score,
    verdict:result.verdict,
    findings:result.findings,
    alternatives:result.alternatives,
    facts,
    explanation:plainExplanation(result),
    riskSummary:result.findings.find(f=>f.level==="block"||f.level==="warn")?.message||"No elevated risk indicators were found.",
    recommendations:result.verdict==="BLOCK"?["Do not install this package."]:result.verdict==="WARN"?["Review the findings before installing."]:["Continue with the normal install process."],
    aiUsed:false,
    viaAnalyzer:false,
    checkedAt:result.checkedAt
  };
}
module.exports={analyzePackage,plainExplanation};

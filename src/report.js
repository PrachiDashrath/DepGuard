
const ICON={ok:"[ ok ]",info:"[info]",warn:"[warn]",block:"[BLOCK]"};
const VICON={ALLOW:"ALLOW",WARN:"WARN ",BLOCK:"BLOCK"};
function printResult(r, {cached=false}={}){
  console.log(`\nDepGuard  ${r.name}${r.version?"@"+r.version:""}${cached?"  (cached verdict)":""}`);
  if(r.description) console.log(`  ${r.description}`);
  console.log(`  Verdict: ${VICON[r.verdict]}   Risk score: ${r.score}/100`);
  for(const f of r.findings) console.log(`  ${ICON[f.level]||"[info]"} ${f.message}${f.points?`  (${f.points>0?"+":""}${f.points})`:""}`);
  if(r.alternatives && r.alternatives.length) console.log(`  Safer / better-known alternative(s): ${r.alternatives.join(", ")}`);
  console.log(r.verdict==="BLOCK" ? "  -> Installation blocked." : r.verdict==="WARN" ? "  -> Proceed only if you recognise and trust this package." : "  -> Cleared to install.");
}
module.exports={printResult};

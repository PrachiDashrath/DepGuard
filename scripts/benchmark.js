#!/usr/bin/env node
// DepGuard benchmark — measured numbers for TESTING.md, never deck targets.
// Usage: node scripts/benchmark.js [--packages 30]
const {checkPackage}=require("../src/checks");
const POPULAR=require("../src/popular");
const cache=require("../src/cache");

const nArg=process.argv.indexOf("--packages");
const N=nArg>0?parseInt(process.argv[nArg+1],10)||30:30;
const ms=t=>`${Math.round(t)} ms`;
async function pool(items, size, fn){
  const out=[]; let i=0;
  await Promise.all(Array.from({length:Math.min(size,items.length)},async ()=>{
    while(i<items.length){ const j=i++; out[j]=await fn(items[j]); }
  })); return out;
}
(async ()=>{
  console.log(`DepGuard benchmark — ${new Date().toISOString()} — node ${process.version} — ${process.platform}`);
  // 1. Cached verdict
  const first=await checkPackage("express",{});
  cache.set("express|for=|deep=false",first);
  let t0=performance.now(); for(let i=0;i<100;i++) cache.get("express|for=|deep=false");
  console.log(`Cached verdict lookup (avg of 100): ${ms((performance.now()-t0)/100)}`);
  // 2. Full uncached checks + false-positive rate on well-known packages
  const sample=POPULAR.filter(p=>!p.startsWith("@")).slice(0,N);
  t0=performance.now();
  const results=await pool(sample,5,async name=>{ const s=performance.now(); const r=await checkPackage(name,{}); return {...r,took:performance.now()-s}; });
  const total=performance.now()-t0;
  const times=results.map(r=>r.took).sort((a,b)=>a-b);
  const median=times[Math.floor(times.length/2)];
  const flagged=results.filter(r=>r.verdict!=="ALLOW");
  console.log(`Full check, ${sample.length} well-known packages: median ${ms(median)}, slowest ${ms(times[times.length-1])}, wall time ${ms(total)} (5 parallel)`);
  console.log(`False-positive candidates (WARN/BLOCK on well-known packages): ${flagged.length}/${sample.length} (${(100*flagged.length/sample.length).toFixed(1)}%)`);
  for(const r of flagged) console.log(`  ${r.verdict} ${r.score}/100 ${r.name} — ${r.findings.filter(f=>f.level!=="ok").map(f=>f.message).join("; ").slice(0,160)}`);
  // 3. Known-bad detection
  for(const bad of ["reqeusts","expresss"]){
    const s=performance.now(); const r=await checkPackage(bad,{});
    console.log(`Known-bad ${bad}: ${r.verdict} ${r.score}/100 in ${ms(performance.now()-s)}`);
  }
})().catch(e=>{ console.error("Benchmark error:",e.message); process.exit(2); });

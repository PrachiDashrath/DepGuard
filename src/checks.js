
const {getPackage,getDownloads,queryOSV}=require("./registry");
const POPULAR=require("./popular");
const {closest,detectSquatVariant}=require("./levenshtein");
const {intentScore,suggestForIntent}=require("./intent");
const {deepScan}=require("./deep");
const {diffVersions,previousVersion}=require("./version-diff");
const {checkTransitive,DANGER_SCRIPT}=require("./transitive");

async function checkPackage(rawName, opts={}){
  const at=rawName.lastIndexOf("@");
  const name = at>0 ? rawName.slice(0,at) : rawName;
  const findings=[]; const add=(level,code,points,message)=>findings.push({level,code,points,message});
  let meta=null, regErr=null;
  try{ meta=await getPackage(name); }catch(e){ regErr=e; }

  // 1. Existence / Registry reachability
  if(regErr){
    add("warn","REGISTRY_UNAVAILABLE",30,`Could not reach npm registry (${regErr.message}) — package could not be verified.`);
    const extra=opts.includeContext?{analysisContext:{metadata:{},registry:{downloadsLastWeek:null,version:null},vulnerabilities:[]}}:{};
    return finish(name,null,findings,[],opts,extra);
  }
  if(!meta){
    const near=closest(name,POPULAR,3).filter(x=>x.distance<=3);
    add("block","NOT_FOUND",100,`'${name}' does not exist on npm. This is the classic AI-hallucinated / slopsquatted name pattern.`);
    const extra=opts.includeContext?{analysisContext:{metadata:{},registry:{downloadsLastWeek:null,version:null},vulnerabilities:[]}}:{};
    return finish(name,null,findings,near.map(x=>x.name),opts,extra);
  }
  const version=(at>0?rawName.slice(at+1):null)||meta["dist-tags"]?.latest;
  const vmeta=meta.versions?.[version]||meta.versions?.[meta["dist-tags"]?.latest]||{};
  const created=meta.time?.created?new Date(meta.time.created):null;
  const ageDays=created?(Date.now()-created)/86400000:null;
  const modified=meta.time?.[version]?new Date(meta.time[version]):null;
  const versionAgeDays=modified?(Date.now()-modified)/86400000:null;

  // 2. Typosquatting — very close to a popular name, but not that name.
  // Short established names collide by chance (qs vs ws, both since ~2011):
  // a real typosquat is new and little-used, so an old, widely-downloaded
  // package is not flagged on name similarity alone.
  const downloadsEarly=await getDownloads(name);
  const established=ageDays!==null&&ageDays>365&&downloadsEarly!==null&&downloadsEarly>1000000;
  const near=closest(name,POPULAR,3);
  const typo=(POPULAR.includes(name)||established)?null:near.find(x=>x.distance>0&&x.distance<=2);
  const squat=(POPULAR.includes(name)||established||typo)?null:detectSquatVariant(name,POPULAR);
  if(typo){
    const severe=typo.distance===1;
    add(severe?"block":"warn","TYPOSQUAT",severe?50:30,
      `Name is ${typo.distance} edit(s) away from popular package '${typo.name}' — possible typosquat. Did you mean '${typo.name}'?`);
  }else if(squat){
    add("warn","TYPOSQUAT",30,
      `Name uses ${squat.kind==="scope"?"a lookalike scope around":"a common affix on"} popular package '${squat.name}' — verify it is the real package.`);
  }
  // 3. Age & freshness
  if(ageDays!==null){
    if(ageDays<7) add("block","VERY_NEW",35,`Package was first published only ${Math.max(0,Math.floor(ageDays))} day(s) ago`);
    else if(ageDays<30) add("warn","NEW",25,`Package is new: first published ${Math.floor(ageDays)} days ago`);
    else if(ageDays<365) add("warn","YOUNG",10,`Package is under a year old (${Math.floor(ageDays)} days)`);
    else add("ok","AGE",0,`Established package: first published ${created.toISOString().slice(0,10)}`);
  }
  if(versionAgeDays!==null && versionAgeDays<3 && ageDays>365) add("warn","FRESH_VERSION",15,`This version was published ${Math.floor(versionAgeDays)} day(s) ago on an old package — check for maintainer takeover`);
  // 4. Downloads / adoption
  const downloads=downloadsEarly;
  if(downloads!==null){
    if(downloads<100) add("warn","LOW_DOWNLOADS",20,`Very low adoption: ${downloads} downloads last week`);
    else if(downloads<1000) add("warn","LOW_DOWNLOADS",10,`Low adoption: ${downloads.toLocaleString()} downloads last week`);
    else add("ok","DOWNLOADS",downloads>100000?-10:0,`Adoption: ${downloads.toLocaleString()} downloads last week`);
  }
  // 5. Maintainers, repo, licence, deprecation
  const maint=(meta.maintainers||[]).length;
  if(maint===0) add("warn","NO_MAINTAINER",20,"No maintainers listed on the registry");
  else if(maint===1) add("info","ONE_MAINTAINER",5,"Single maintainer (bus-factor / takeover risk)");
  if(!vmeta.repository && !meta.repository) add("warn","NO_REPO",10,"No source repository linked — code cannot be inspected at its home");
  if(!vmeta.license && !meta.license) add("warn","NO_LICENSE",10,"No licence declared");
  if(vmeta.deprecated) add("warn","DEPRECATED",30,`Deprecated: ${String(vmeta.deprecated).slice(0,120)}`);
  if(vmeta.dist?.attestations) add("ok","PROVENANCE",-5,"Has npm provenance attestation (Sigstore)");
  // 6. Install scripts — the main install-time attack surface
  const scripts=vmeta.scripts||{};
  const hooks=["preinstall","install","postinstall","prepare"].filter(h=>scripts[h]);
  for(const h of hooks){
    const body=scripts[h];
    if(DANGER_SCRIPT.test(body)) add("block","DANGEROUS_SCRIPT",50,`Install script '${h}' looks dangerous: ${body.slice(0,140)}`);
    else add("warn","INSTALL_SCRIPT",25,`Has an '${h}' install script (runs automatically with your credentials): ${body.slice(0,120)}`);
  }
  if(!hooks.length) add("ok","NO_INSTALL_SCRIPT",0,"No install scripts — nothing runs automatically on install");
  // 6b. Version diff — takeover signals vs the previously published version:
  // publisher changed, install script newly added, repository moved.
  findings.push(...diffVersions(previousVersion(meta,version), vmeta));
  // 7. Known vulnerabilities / malware (OSV, includes MAL- malware advisories)
  const vulns=await queryOSV(name,version);
  for(const v of vulns.slice(0,10)){
    const isMal=/^MAL-/.test(v.id);
    add(isMal?"block":"warn", isMal?"KNOWN_MALWARE":"KNOWN_VULN", isMal?100:20,
      `${isMal?"Known malware advisory":"Known vulnerability"}: ${v.id} — ${(v.summary||"").slice(0,120)}`);
  }
  if(!vulns.length) add("ok","NO_KNOWN_VULN",0,"No known vulnerabilities for this version (OSV)");
  // 7b. Transitive dependencies — install scripts, missing deps, and OSV malware/vulns
  if(opts.transitive!==false) findings.push(...await checkTransitive(name,version,vmeta,opts));
  // 8. Intent match — is this the RIGHT package for what was asked for?
  let alternatives=suggestForIntent(opts.for||"");
  if(typo) alternatives=[typo.name,...alternatives];
  else if(squat) alternatives=[squat.name,...alternatives];
  if(opts.for){
    const m=intentScore(opts.for,{name,description:vmeta.description||meta.description||"",keywords:vmeta.keywords||meta.keywords||[]});
    if(m && m.ratio===0) add("warn","INTENT_MISMATCH",30,`Package description/keywords do not match what you asked for ("${opts.for}"). It may be the wrong package, even if it is safe.`);
    else if(m) add("ok","INTENT_MATCH",0,`Matches your intent "${opts.for}" via: ${m.hits.join(", ")||"name"}`);
  }
  // 9. Deep static scan of the actual tarball (opt-in or adaptive on risky/warned packages; never executes code)
  const shouldAdaptiveDeep=opts.deep==="auto" && findings.some(f=>
    f.code==="INSTALL_SCRIPT"||f.code==="DANGEROUS_SCRIPT"||f.code==="NEW_INSTALL_SCRIPT"||f.level==="warn");
  if(opts.deep===true || shouldAdaptiveDeep) findings.push(...await deepScan(vmeta));

  const extra={description:vmeta.description||meta.description||"",downloads,version};
  if(opts.includeContext){
    extra.analysisContext={
      metadata:{
        description:vmeta.description||meta.description||null,
        firstPublished:meta.time?.created||null,
        maintainers:(meta.maintainers||[]).map(m=>m.name).filter(Boolean),
        repository:vmeta.repository?.url||vmeta.repository||meta.repository?.url||meta.repository||null,
        license:vmeta.license||meta.license||null
      },
      registry:{downloadsLastWeek:downloads,version:version||null},
      vulnerabilities:vulns.map(v=>({id:v.id,summary:v.summary||"",malware:/^MAL-/.test(v.id)}))
    };
  }
  return finish(name,version,findings,[...new Set(alternatives)],opts,extra);
}
function finish(name,version,findings,alternatives,opts,extra={}){
  let score=findings.reduce((s,f)=>s+f.points,0); score=Math.max(0,Math.min(100,score));
  const policy=opts.policy||{warnScore:30,blockScore:60,allow:[],block:[]};
  let verdict= score>=policy.blockScore?"BLOCK": score>=policy.warnScore?"WARN":"ALLOW";
  if(findings.some(f=>f.level==="block")) verdict = score>=40 ? "BLOCK" : verdict==="ALLOW"?"WARN":verdict;
  if(policy.block?.includes(name)) verdict="BLOCK";
  if(policy.allow?.includes(name) && !findings.some(f=>f.code==="KNOWN_MALWARE"||f.code==="TRANSITIVE_KNOWN_MALWARE"||f.code==="NOT_FOUND")) verdict="ALLOW";
  if(policy.denyInstallScripts && findings.some(f=>f.code==="INSTALL_SCRIPT"||f.code==="DANGEROUS_SCRIPT"||f.code==="TRANSITIVE_INSTALL_SCRIPT"||f.code==="TRANSITIVE_DANGEROUS_SCRIPT")) verdict="BLOCK";
  return {name,version,score,verdict,findings,alternatives:alternatives||[],checkedAt:new Date().toISOString(),...extra};
}
module.exports={checkPackage,finish};

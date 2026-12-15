const {getPackage,queryOSVBatch}=require("./registry");

const DANGER_SCRIPT=/curl|wget|\.ssh|\.aws|id_rsa|process\.env|eval\(|base64|nc\s|\/dev\/tcp|powershell|certutil/i;
const HOOKS=["preinstall","install","postinstall"];

function parseSemver(v){
  const m=String(v||"").trim().match(/^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/);
  if(!m) return null;
  return {major:+m[1],minor:+m[2],patch:+m[3],pre:m[4]||""};
}

function cmpSemver(a,b){
  if(a.major!==b.major) return a.major-b.major;
  if(a.minor!==b.minor) return a.minor-b.minor;
  if(a.patch!==b.patch) return a.patch-b.patch;
  if(!a.pre&&!b.pre) return 0;
  if(!a.pre) return 1;
  if(!b.pre) return -1;
  return a.pre<b.pre?-1:a.pre>b.pre?1:0;
}

function expandComparator(tok){
  tok=tok.trim();
  if(!tok||tok==="*"||tok==="x"||tok==="X") return ()=>true;
  if(tok.startsWith("^")){
    const p=tok.slice(1).split(".");
    const ma=+p[0], mi=p[1]===undefined||p[1]==="x"||p[1]==="*"?null:+p[1], pa=p[2]===undefined||p[2]==="x"||p[2]==="*"?null:+p[2];
    if(Number.isNaN(ma)) return null;
    const min={major:ma,minor:mi??0,patch:pa??0,pre:""};
    let max;
    if(ma>0) max={major:ma+1,minor:0,patch:0,pre:""};
    else if(mi!==null&&mi>0) max={major:0,minor:mi+1,patch:0,pre:""};
    else if(pa!==null) max={major:0,minor:0,patch:pa+1,pre:""};
    else max={major:0,minor:1,patch:0,pre:""};
    return (v)=>cmpSemver(v,min)>=0 && cmpSemver(v,max)<0 && (!v.pre||cmpSemver(v,min)===0);
  }
  if(tok.startsWith("~")){
    const p=tok.slice(1).split(".");
    const ma=+p[0], mi=p[1]===undefined||p[1]==="x"||p[1]==="*"?null:+p[1], pa=p[2]===undefined||p[2]==="x"||p[2]==="*"?null:+p[2];
    if(Number.isNaN(ma)) return null;
    const min={major:ma,minor:mi??0,patch:pa??0,pre:""};
    const max=mi===null?{major:ma+1,minor:0,patch:0,pre:""}:{major:ma,minor:mi+1,patch:0,pre:""};
    return (v)=>cmpSemver(v,min)>=0 && cmpSemver(v,max)<0 && (!v.pre||cmpSemver(v,min)===0);
  }
  const opM=tok.match(/^(>=|<=|>|<|=)?\s*v?(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?(?:-([0-9A-Za-z.-]+))?$/);
  if(!opM) return null;
  const op=opM[1]||"=";
  const ma=+opM[2];
  const mi=opM[3]&&!/^[xX*]$/.test(opM[3])?+opM[3]:null;
  const pa=opM[4]&&!/^[xX*]$/.test(opM[4])?+opM[4]:null;
  const pre=opM[5]||"";
  if(op==="=" && (mi===null||pa===null)){
    const min={major:ma,minor:mi??0,patch:pa??0,pre:""};
    const max=mi===null?{major:ma+1,minor:0,patch:0,pre:""}:{major:ma,minor:mi+1,patch:0,pre:""};
    return (v)=>cmpSemver(v,min)>=0 && cmpSemver(v,max)<0 && !v.pre;
  }
  const target={major:ma,minor:mi??0,patch:pa??0,pre};
  return (v)=>{
    if(v.pre&&!pre&&(v.major!==target.major||v.minor!==target.minor||v.patch!==target.patch)) return false;
    const c=cmpSemver(v,target);
    if(op===">=") return c>=0;
    if(op==="<=") return c<=0;
    if(op===">") return c>0;
    if(op==="<") return c<0;
    return c===0;
  };
}

function matchesRange(versionStr, range){
  const v=parseSemver(versionStr);
  if(!v) return false;
  const orParts=String(range||"*").split("||").map(s=>s.trim()).filter(Boolean);
  if(!orParts.length) return true;
  for(const part of orParts){
    const tokens=part.replace(/([<>]=?|=)\s+/g,"$1").split(/\s+/).filter(Boolean);
    const preds=tokens.map(expandComparator);
    if(preds.some(p=>p===null)) continue;
    if(preds.every(p=>p(v))) return true;
  }
  return false;
}

/**
 * Resolve a semver range against a package's versions map and dist-tags.
 * Falls back to distTags.latest if the range cannot be parsed or matched.
 */
function resolveVersion(versionsObj={}, distTags={}, range="*"){
  const keys=Object.keys(versionsObj);
  if(!keys.length) return null;
  const r=String(range||"*").trim();
  if(distTags[r]&&versionsObj[distTags[r]]) return distTags[r];
  if(versionsObj[r]) return r;
  const matched=keys
    .map(k=>({k,s:parseSemver(k)}))
    .filter(x=>x.s && matchesRange(x.k,r))
    .sort((a,b)=>cmpSemver(b.s,a.s));
  if(matched.length) return matched[0].k;
  return distTags.latest&&versionsObj[distTags.latest]?distTags.latest:keys[keys.length-1];
}

/**
 * Inspect transitive dependencies (BFS) for install scripts, missing packages,
 * and known OSV malware/vulnerabilities without executing any package code.
 */
async function checkTransitive(rootName, rootVersion, rootVmeta, opts={}){
  const maxDepth=opts.maxTransitiveDepth??3;
  const maxPackages=opts.maxTransitivePackages??40;
  const concurrency=opts.transitiveConcurrency??8;
  const fetchPkg=opts.getPackage||getPackage;
  const osvBatch=opts.queryOSVBatch||queryOSVBatch;

  const directDeps={...(rootVmeta?.dependencies||{}),...(rootVmeta?.optionalDependencies||{})};
  const rootEntries=Object.entries(directDeps);
  if(!rootEntries.length) return [];

  const findings=[];
  const visited=new Set([`${rootName}@${rootVersion||""}`]);
  const pkgCache=new Map();
  const resolved=[]; // {name, version, path, vmeta}

  function cachedGet(name){
    if(!pkgCache.has(name)) pkgCache.set(name,Promise.resolve().then(()=>fetchPkg(name)).catch(()=>null));
    return pkgCache.get(name);
  }

  let frontier=rootEntries.map(([name,range])=>({name,range,depth:1,path:`${rootName} -> ${name}`}));

  while(frontier.length && resolved.length<maxPackages){
    const batch=frontier.splice(0,concurrency);
    const fetched=await Promise.all(batch.map(async item=>({item,meta:await cachedGet(item.name)})));

    for(const {item,meta} of fetched){
      if(resolved.length>=maxPackages) break;
      if(!meta){
        if(!visited.has(`${item.name}@missing`)){
          visited.add(`${item.name}@missing`);
          findings.push({level:"block",code:"TRANSITIVE_NOT_FOUND",points:60,
            message:`Transitive dependency '${item.name}' (${item.path}) does not exist on npm`});
        }
        continue;
      }
      const ver=resolveVersion(meta.versions,meta["dist-tags"]||{},item.range);
      if(!ver) continue;
      const key=`${item.name}@${ver}`;
      if(visited.has(key)) continue;
      visited.add(key);

      const vmeta=meta.versions?.[ver]||{};
      resolved.push({name:item.name,version:ver,path:item.path,vmeta});

      const scripts=vmeta.scripts||{};
      for(const h of HOOKS){
        const body=scripts[h];
        if(!body) continue;
        if(DANGER_SCRIPT.test(body)){
          findings.push({level:"block",code:"TRANSITIVE_DANGEROUS_SCRIPT",points:50,
            message:`Transitive dependency '${key}' (${item.path}) has dangerous '${h}' script: ${String(body).slice(0,120)}`});
        }else{
          findings.push({level:"warn",code:"TRANSITIVE_INSTALL_SCRIPT",points:20,
            message:`Transitive dependency '${key}' (${item.path}) has '${h}' install script: ${String(body).slice(0,100)}`});
        }
      }

      if(item.depth<maxDepth && resolved.length<maxPackages){
        const nextDeps={...(vmeta.dependencies||{}),...(vmeta.optionalDependencies||{})};
        for(const [depName,depRange] of Object.entries(nextDeps)){
          frontier.push({name:depName,range:depRange,depth:item.depth+1,path:`${item.path} -> ${depName}`});
        }
      }
    }
  }

  if(resolved.length){
    const osvResults=await osvBatch(resolved.map(r=>({name:r.name,version:r.version})));
    let vulnFindings=0;
    for(let i=0;i<resolved.length;i++){
      const r=resolved[i];
      const vulns=osvResults[i]||[];
      for(const v of vulns.slice(0,5)){
        const isMal=/^MAL-/.test(v.id);
        if(isMal){
          findings.push({level:"block",code:"TRANSITIVE_KNOWN_MALWARE",points:100,
            message:`Transitive dependency '${r.name}@${r.version}' (${r.path}) has known malware advisory: ${v.id} — ${(v.summary||"").slice(0,100)}`});
        }else if(vulnFindings<3){
          vulnFindings++;
          findings.push({level:"warn",code:"TRANSITIVE_KNOWN_VULN",points:15,
            message:`Transitive dependency '${r.name}@${r.version}' (${r.path}) has known vulnerability: ${v.id} — ${(v.summary||"").slice(0,100)}`});
        }
      }
    }
  }

  if(!findings.length && resolved.length){
    findings.push({level:"ok",code:"TRANSITIVE_CLEAN",points:0,
      message:`Checked ${resolved.length} transitive dep(s) — no install scripts or known malware found`});
  }
  return findings;
}

module.exports={checkTransitive,resolveVersion,matchesRange,DANGER_SCRIPT};

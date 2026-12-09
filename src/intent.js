
const ALT=require("./alternatives");
const STOP=new Set("a an the for to of and or i want need package library please install using use".split(" "));
function tokens(s){ return (s||"").toLowerCase().replace(/[^a-z0-9@/_ -]/g," ").split(/\s+/).filter(t=>t&&!STOP.has(t)); }
function intentScore(intent, meta){
  if(!intent) return null;
  const want=new Set(tokens(intent));
  const hay=new Set([...tokens(meta.name),...tokens(meta.description),...(meta.keywords||[]).flatMap(k=>tokens(k))]);
  const hits=[...want].filter(t=>hay.has(t));
  return {hits, wanted:[...want], ratio: want.size?hits.length/want.size:0};
}
function suggestForIntent(intent){
  if(!intent) return [];
  const want=new Set(tokens(intent)); if(!want.size) return [];
  const out=new Set();
  for(const [key, pkgs] of Object.entries(ALT)){
    if(key.split(" ").some(t=>want.has(t))) pkgs.forEach(p=>out.add(p));
  } return [...out];
}
module.exports={intentScore,suggestForIntent,tokens};

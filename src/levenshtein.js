
function levenshtein(a,b){
  if(a===b) return 0;
  const m=a.length,n=b.length; if(!m) return n; if(!n) return m;
  let prev=Array.from({length:n+1},(_,i)=>i), cur=new Array(n+1);
  for(let i=1;i<=m;i++){ cur[0]=i;
    for(let j=1;j<=n;j++){ cur[j]=Math.min(prev[j]+1,cur[j-1]+1,prev[j-1]+(a[i-1]===b[j-1]?0:1)); }
    [prev,cur]=[cur,prev];
  } return prev[n];
}
function closest(name, list, max=5){
  return list.map(p=>({name:p,distance:levenshtein(name.toLowerCase(),p.toLowerCase())}))
    .filter(x=>x.name!==name).sort((x,y)=>x.distance-y.distance).slice(0,max);
}
module.exports={levenshtein,closest};

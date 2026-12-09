
const {test}=require("node:test"); const assert=require("node:assert");
const {levenshtein,closest}=require("../src/levenshtein");
const {intentScore,suggestForIntent}=require("../src/intent");
const {finish}=require("../src/checks");
const {parseTar}=require("../src/deep");
const zlib=require("zlib");

test("levenshtein catches 1-edit typosquats",()=>{ assert.equal(levenshtein("reqeusts","requests"),2); assert.equal(levenshtein("expresss","express"),1); assert.equal(levenshtein("lodash","lodash"),0); });
test("closest ranks the real package first",()=>{ const c=closest("expres",["express","lodash","react"],3); assert.equal(c[0].name,"express"); });
test("intent mismatch is detectable",()=>{ const m=intentScore("validate email addresses",{name:"left-pad",description:"pad strings",keywords:["string"]}); assert.equal(m.ratio,0); });
test("intent suggestions return known-good packages",()=>{ assert.ok(suggestForIntent("http request client").includes("axios")); });
test("scoring: a block-level finding blocks",()=>{ const r=finish("x","1.0.0",[{level:"block",code:"X",points:50,message:"bad"}],[],{}); assert.equal(r.verdict,"BLOCK"); });
test("scoring: clean package is allowed",()=>{ const r=finish("x","1.0.0",[{level:"ok",code:"OK",points:0,message:"fine"}],[],{}); assert.equal(r.verdict,"ALLOW"); });
test("allowlist cannot override known malware",()=>{ const r=finish("x","1.0.0",[{level:"block",code:"KNOWN_MALWARE",points:100,message:"mal"}],[],{policy:{warnScore:30,blockScore:60,allow:["x"],block:[]}}); assert.equal(r.verdict,"BLOCK"); });
test("tar parser reads file entries without executing anything",()=>{
  const content=Buffer.from("console.log(1)"); const hdr=Buffer.alloc(512); hdr.write("package/index.js",0); hdr.write(content.length.toString(8).padStart(11,"0"),124); hdr[156]=48;
  const buf=Buffer.concat([hdr,content,Buffer.alloc(512-(content.length%512))]);
  const files=parseTar(buf); assert.equal(files.length,1); assert.equal(files[0].data.toString(),"console.log(1)");
});

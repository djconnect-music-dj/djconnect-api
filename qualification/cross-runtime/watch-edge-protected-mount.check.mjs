/** Real edge verification with an isolated, credential-free custody fixture. */
import assert from "node:assert/strict";
import {test} from "node:test";
import {build} from "esbuild";

const compiled=await build({entryPoints:["src/watch-lifecycle/shared-watch-edge-protected-mount.ts"],
 bundle:true,format:"esm",target:"es2024",write:false});
const {default:mount}=await import("data:text/javascript;base64,"+
 Buffer.from(compiled.outputFiles[0].contents).toString("base64"));
const endpoint="https://watch-machine-edge.djconnect.dev/v1/watch/moments/machine";
const issuer="https://fixture-relay.cloudflareaccess.com";
const audience="a".repeat(64), bridgeServiceIdentity="b".repeat(32)+".access";
const encode=value=>Buffer.from(JSON.stringify(value)).toString("base64url");
const keyPair=await crypto.subtle.generateKey({name:"RSASSA-PKCS1-v1_5",modulusLength:2048,
 publicExponent:Uint8Array.of(1,0,1),hash:"SHA-256"},false,["sign","verify"]);
const key={...await crypto.subtle.exportKey("jwk",keyPair.publicKey),use:"sig",kid:"test-key"};
const header=async(extra={})=>{
 const t=Math.floor(Date.now()/1000);
 const frame=encode({alg:"RS256",typ:"JWT",kid:key.kid})+"."+encode({iss:issuer,aud:[audience],
  common_name:bridgeServiceIdentity,type:"app",sub:"",iat:t,exp:t+25,...extra});
 return frame+"."+Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",keyPair.privateKey,Buffer.from(frame))).toString("base64url");
};
const proof="v1.AA."+Buffer.alloc(64).toString("base64url");
const request=async(action="owner_snapshot",wire="{}",options={})=>new Request(options.url??endpoint,{method:"POST",
 headers:{"content-type":"application/json","cf-access-jwt-assertion":await header(options.extra)},
 body:JSON.stringify({version:1,action,wire,proof})});

function ports(){
 const t=Date.now();
 let state={endpoint,issuer,audience,bridgeServiceIdentity,
  generation:"c".repeat(64),observedAtMs:t,expiresAtMs:t+13000},reads=0,keys=0,calls=[],revokeAt=0;
 const reply=(a,p,w)=>{calls.push([a,p,w]);return Response.json({accepted:true});};
 return {
  change:value=>{state=value;},expireOnRead:n=>{revokeAt=n;}, permit:()=>state,
  reads:()=>reads,keys:()=>keys,calls,
  env:{WATCH_MACHINE_EDGE_CUSTODIAN:{
    async readWatchEdgePermit(){reads++;return reads===revokeAt?
     {...state,generation:"d".repeat(64)}:state;},
    async readWatchEdgeAccessKey(generation,kid){assert.equal(generation,state.generation);assert.equal(kid,key.kid);keys++;return key;},
   },WATCH_MACHINE_AUTHORITY:{
    watchEnrollment:(p,a,w)=>reply(a,p,w),watchPublication:(p,a,w)=>reply(a,p,w),
    watchOwnerSnapshot:(p,w)=>reply("owner_snapshot",p,w),
   }},
 };
}

test("unbound or wrong route stays closed without reading custody",async()=>{
 const x=ports();
 assert.equal((await mount.fetch(await request(),{})).status,404);
 assert.equal((await mount.fetch(await request("owner_snapshot","{}",{url:endpoint+"?other=1"}),x.env)).status,404);
 assert.equal(x.reads(),0);
 assert.equal(x.calls.length,0);
});

test("protected binding forwards all seven actions and not the Access assertion",async()=>{
 const x=ports();
 const inputs=[["owner_snapshot","{}"],["native_challenge","null"],["pre_key_scope",JSON.stringify(Buffer.alloc(32).toString("base64url"))],
  ["native_register","{}"],["native_status","{}"],["publication_challenge","{}"],["publication_dispatch","{}"]];
 for(const [a,w] of inputs)assert.equal((await mount.fetch(await request(a,w),x.env)).status,200);
 assert.deepEqual(x.calls,inputs.map(([a,w])=>[a,proof,w]));
 assert.equal(x.keys(),7);
});

test("expired, altered, or mismatched custody never reaches the private RPC",async()=>{
 const x=ports();
 x.change({...x.permit(),expiresAtMs:Date.now()-1});
 assert.equal((await mount.fetch(await request(),x.env)).status,404);
 const y=ports();
 y.expireOnRead(4);
 assert.equal((await mount.fetch(await request(),y.env)).status,403);
 assert.equal(y.keys(),1);
 assert.equal(y.calls.length,0);
 const z=ports();
 assert.equal((await mount.fetch(await request("owner_snapshot","{}",{extra:{aud:["d".repeat(64)]}}),z.env)).status,403);
 assert.equal(z.keys(),0);
 assert.equal(z.calls.length,0);
});

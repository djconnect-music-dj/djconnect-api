/** Run the exact built edge bytes in Workerd with isolated named test bindings. */
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {isAbsolute,join,resolve} from "node:path";

const [repo,modulesRoot,source,extra]=process.argv.slice(2);
assert(isAbsolute(repo)&&isAbsolute(modulesRoot)&&/^[a-f0-9]{40}$/.test(source)&&!extra);
const moduleName="watch-machine-edge.mjs", authorityName="watch-machine-authority.mjs";
const report=JSON.parse(await readFile(join(modulesRoot,"local-compile-measurement.json"),"utf8"));
const bytes=await readFile(join(modulesRoot,moduleName)), authorityBytes=await readFile(join(modulesRoot,authorityName));
const hash=raw=>createHash("sha256").update(raw).digest("hex");
assert.equal(report.kind,"untrusted_local_fresh_compile_measurement_v1");
assert.equal(report.source_sha,source);
assert.equal(report.module_sha256[moduleName],hash(bytes));
assert.equal(report.module_sha256[authorityName],hash(authorityBytes));
const endpoint="https://watch-machine-edge.djconnect.dev/v1/watch/moments/machine";
const issuer="https://fixture-relay.cloudflareaccess.com", audience="a".repeat(64), bridgeServiceIdentity="b".repeat(32)+".access";
const keyPair=await crypto.subtle.generateKey({name:"RSASSA-PKCS1-v1_5",modulusLength:2048,
 publicExponent:Uint8Array.of(1,0,1),hash:"SHA-256"},false,["sign","verify"]);
const key={...await crypto.subtle.exportKey("jwk",keyPair.publicKey),use:"sig",kid:"test-key"};
const b64=data=>Buffer.from(JSON.stringify(data)).toString("base64url");
const auth=async(aud=audience)=>{
 const t=Math.floor(Date.now()/1000);
 const frame=b64({alg:"RS256",typ:"JWT",kid:key.kid})+"."+b64({iss:issuer,aud:[aud],
  common_name:bridgeServiceIdentity,type:"app",sub:"",iat:t,exp:t+25});
 return frame+"."+Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",keyPair.privateKey,Buffer.from(frame))).toString("base64url");
};
const proof="v1.AA."+Buffer.alloc(64).toString("base64url");
const fixtureCode=`
 import {WorkerEntrypoint} from "cloudflare:workers";
 export class FixtureLeaseSource extends WorkerEntrypoint {
  currentWatchEdgeLease(){return this.env.SIGNED_LEASE;}
 }
 export class FixtureAuthority extends WorkerEntrypoint {
  watchEnrollment(p,a,w){return Response.json({proof:p,action:a,wire:w});}
  watchPublication(p,a,w){return Response.json({proof:p,action:a,wire:w});}
  watchOwnerSnapshot(p,w){return Response.json({proof:p,action:"owner_snapshot",wire:w});}
 }
 export default {fetch(){return new Response(null,{status:404});}};
`;
// Miniflare fetch adds browser headers; the test transport removes only that
// automatic header before handing the request to the exact, unaltered module.
const frontCode=`export default {fetch(request,env){
 const headers=new Headers(request.headers);
 headers.delete("sec-fetch-mode");
 return env.EDGE.fetch(new Request(request,{headers}));
}};`;
const module=(name,contents)=>[{type:"ESModule",path:resolve(modulesRoot,name),contents}];
const observedAtMs=Date.now();
const permit={endpoint,issuer,audience,bridgeServiceIdentity,generation:"c".repeat(64),observedAtMs,expiresAtMs:observedAtMs+14_000};
const leaseSigner=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
const signerSpki=Buffer.from(await crypto.subtle.exportKey("spki",leaseSigner.publicKey)).toString("base64url");
const signedJwk={kid:key.kid,kty:key.kty,alg:key.alg,use:key.use,n:key.n,e:key.e};
const ordered=value=>Array.isArray(value)?value.map(ordered):value&&typeof value==="object"?
 Object.fromEntries(Object.keys(value).sort().map(k=>[k,ordered(value[k])])):value;
const leaseBody=JSON.stringify(ordered({kind:"watch_machine_edge_custody_lease_v1",permit,keys:[signedJwk]}));
const leaseSignature=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},leaseSigner.privateKey,
 Buffer.from("DJC-WATCH-EDGE-CUSTODY-LEASE-V1\n"+leaseBody));
const signedLease={payload:Buffer.from(leaseBody).toString("base64url"),
 signature:Buffer.from(leaseSignature).toString("base64url")};
let outbound=0;
const routes=[
 {name:"fixture",modules:module("test-fixture.mjs",fixtureCode),bindings:{SIGNED_LEASE:signedLease}},
 {name:"authority",modules:module(authorityName,authorityBytes.toString("utf8")),compatibilityFlags:["nodejs_compat"],
  bindings:{WATCH_MACHINE_EDGE_LEASE_SIGNER_SPKI:signerSpki},
  serviceBindings:{WATCH_MACHINE_EDGE_PERMIT_SOURCE:{name:"fixture",entrypoint:"FixtureLeaseSource"}}},
 {name:"edge",modules:module(moduleName,bytes.toString("utf8")),
  serviceBindings:{WATCH_MACHINE_EDGE_CUSTODIAN:{name:"authority",entrypoint:"WatchEdgeCustodian"},
   WATCH_MACHINE_AUTHORITY:{name:"fixture",entrypoint:"FixtureAuthority"}}},
 {name:"edge-unbound",modules:module(moduleName,bytes.toString("utf8"))},
 {name:"test-front",modules:module("test-front.mjs",frontCode),serviceBindings:{EDGE:"edge"}},
].map(value=>({...value,modulesRoot,compatibilityDate:"2026-06-20",
 outboundService:()=>{outbound++;return new Response(null,{status:503});}}));
const require=createRequire(createRequire(join(repo,"package.json")).resolve("wrangler"));
const {Miniflare,convertV4MiniflareOptions,Log,LogLevel}=require("miniflare");
const runtime=new Miniflare({...convertV4MiniflareOptions({workers:routes,log:new Log(LogLevel.NONE)}),
 host:"127.0.0.1",port:0,enableDevRegistry:false});
try{
 assert.equal((await runtime.ready).hostname,"127.0.0.1");
 const front=await runtime.getWorker("test-front");
 const closed=await runtime.getWorker("edge-unbound");
 const cases=[
  ["owner_snapshot","{}"],["native_challenge","null"],["pre_key_scope",JSON.stringify(Buffer.alloc(32).toString("base64url"))],
  ["native_register","{}"],["native_status","{}"],["publication_challenge","{}"],["publication_dispatch","{}"],
 ];
 const send=async(worker,action,wire,token=undefined)=>worker.fetch(endpoint,{method:"POST",
  headers:{"content-type":"application/json","cf-access-jwt-assertion":token??await auth()},
  body:JSON.stringify({version:1,action,proof,wire})});
 assert.equal((await send(closed,...cases[0])).status,404);
 assert.equal((await send(front,...cases[0],await auth("d".repeat(64)))).status,403);
 for(const [action,wire] of cases){
  const res=await send(front,action,wire);
  assert.equal(res.status,200,action);
  assert.deepEqual(await res.json(),{proof,action,wire});
 }
 assert.equal(outbound,0);
 console.log(JSON.stringify({kind:"local_exact_compiled_edge_mount_fixture_v1",
  source_sha:source,positive_actions:cases.length,compiled_custodian:true,missing_binding_denied:true,
  wrong_audience_denied:true,outbound_attempts:outbound,activation_allowed:false}));
} finally {await runtime.dispose();}

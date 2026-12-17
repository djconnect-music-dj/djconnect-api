/** Run the exact built edge bytes in Workerd with isolated named test bindings. */
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {isAbsolute,join,resolve} from "node:path";

const [repo,modulesRoot,source,extra]=process.argv.slice(2);
assert(isAbsolute(repo)&&isAbsolute(modulesRoot)&&/^[a-f0-9]{40}$/.test(source)&&!extra);
const moduleName="watch-machine-edge.mjs", authorityName="watch-machine-authority.mjs", brokerName="watch-machine-broker.mjs";
const report=JSON.parse(await readFile(join(modulesRoot,"local-compile-measurement.json"),"utf8"));
const bytes=await readFile(join(modulesRoot,moduleName)), authorityBytes=await readFile(join(modulesRoot,authorityName));
const brokerBytes=await readFile(join(modulesRoot,brokerName));
const hash=raw=>createHash("sha256").update(raw).digest("hex");
assert.equal(report.kind,"untrusted_local_fresh_compile_measurement_v1");
assert.equal(report.source_sha,source);
assert.equal(report.module_sha256[moduleName],hash(bytes));
assert.equal(report.module_sha256[authorityName],hash(authorityBytes));
assert.equal(report.module_sha256[brokerName],hash(brokerBytes));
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
// Only the test can call these named private methods. None is added to the product HTTP surface.
const namedProbeCode=`export default {async fetch(_request,env){
 const scope="a".repeat(64), nonce="b".repeat(64);
 const owner=env.REPLAY.get(env.REPLAY.idFromName("djc-watch-machine-broker-replay-v1:"+scope));
 const invalid=env.REPLAY.get(env.REPLAY.idFromName("not-the-bound-owner"));
 const until=Date.now()+15000;
 return Response.json([
  await invalid.reserve(scope,nonce,until),
  await owner.reserve(scope,nonce,until),
  await owner.reserve(scope,nonce,until),
 ]);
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
  durableObjects:{WATCH_MOMENTS_OWNER:{className:"WatchMomentOwner",useSQLite:true}},
  bindings:{WATCH_MACHINE_EDGE_LEASE_SIGNER_SPKI:signerSpki},
  serviceBindings:{WATCH_MACHINE_EDGE_PERMIT_SOURCE:{name:"fixture",entrypoint:"FixtureLeaseSource"}}},
 {name:"edge",modules:module(moduleName,bytes.toString("utf8")),
  serviceBindings:{WATCH_MACHINE_EDGE_CUSTODIAN:{name:"authority",entrypoint:"WatchEdgeCustodian"},
   WATCH_MACHINE_AUTHORITY:{name:"fixture",entrypoint:"FixtureAuthority"}}},
 {name:"edge-named",modules:module(moduleName,bytes.toString("utf8")),
  serviceBindings:{WATCH_MACHINE_EDGE_CUSTODIAN:{name:"authority",entrypoint:"WatchEdgeCustodian"},
   WATCH_MACHINE_AUTHORITY:{name:"authority",entrypoint:"WatchMomentRpc"}}},
 {name:"broker",modules:module(brokerName,brokerBytes.toString("utf8")),compatibilityFlags:["nodejs_compat"],
  durableObjects:{WATCH_MACHINE_BROKER_REPLAY:{className:"WatchMachineBrokerReplayActor",useSQLite:true}},
  serviceBindings:{EDGE:"edge-named"}},
 {name:"test-named-front",modules:module("test-front.mjs",frontCode),serviceBindings:{EDGE:"edge-named"}},
 {name:"test-private-named-probe",modules:module("test-private-named-probe.mjs",namedProbeCode),
  durableObjects:{REPLAY:{className:"WatchMachineBrokerReplayActor",scriptName:"broker",useSQLite:true}}},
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
 const named=await runtime.getWorker("test-named-front");
 const broker=await runtime.getWorker("broker");
 const namedDenials=[];
 for(const testCase of cases) {
  const edgeResult=await send(named,...testCase);
  assert.equal(edgeResult.status,403,testCase[0]+" must reach the exact closed authority");
  namedDenials.push(edgeResult.status);
  await edgeResult.body?.cancel();
 }
 const brokerResult=await send(broker,...cases[0]);
 assert.equal(brokerResult.status,404);
 await brokerResult.body?.cancel();
 const privateProbe=await runtime.getWorker("test-private-named-probe");
 const replayResult=await (await privateProbe.fetch("https://closed-check.invalid/")).json();
 assert.deepEqual(replayResult,[false,true,false]);
 assert.equal(outbound,0);
 console.log(JSON.stringify({kind:"local_exact_compiled_edge_mount_fixture_v1",
  source_sha:source,positive_actions:cases.length,compiled_custodian:true,missing_binding_denied:true,
  named_authority_denials:namedDenials,exact_broker_unselected:404,broker_replay_sqlite:replayResult,
  wrong_audience_denied:true,outbound_attempts:outbound,activation_allowed:false}));
} finally {await runtime.dispose();}

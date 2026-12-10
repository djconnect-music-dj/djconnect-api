import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import test from "node:test";
import {CHANNELS,MEMBERS,commonReadinessSigningBytes,createCommonRuntimeReadinessGate} from "./common-runtime-readiness.mjs";
const hash=bytes=>createHash("sha256").update(bytes).digest("hex");
const serial=value=>{
 if(value===null||typeof value!=="object")return JSON.stringify(value);
 if(Array.isArray(value))return "["+value.map(serial).join(",")+"]";
 return "{"+Object.keys(value).sort().map(k=>JSON.stringify(k)+":"+serial(value[k])).join(",")+"}";
};
const signAlg={name:"ECDSA",hash:"SHA-256"};
const newKey=()=>crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
const scope=(role,apns_environment)=>({role,apns_environment,provider_scope_sha256:hash(role+"#"+apns_environment)});
const wanted={role:"watch_moments",apns_environment:"production"};
async function fixtures(){
 const signer=await newKey();
 const release={relay_source_sha:"1".repeat(40),relay_source_tree:"2".repeat(40),watch_source_tree:"3".repeat(40),
  controller_source_tree:"4".repeat(40),assembled_artifact_sha256:hash("integrated"),final_run_id:"89"};
 const participants=[...CHANNELS,"watch_moments"];
 const providers=["production","sandbox"].flatMap(realm=>participants
  .filter(role=>realm==="production"||role!=="watch_smart_stack").sort().map(role=>scope(role,realm)));
 const stamp=120_000;
 let at=stamp, revoked=false,pointer,gathered,liveMirrors;
 const payload={schema_version:1,kind:"integrated_apple_push_readiness_v1",state:"ready",generation:17,
  issued_at_ms:stamp-200,expires_at_ms:stamp+5000,release,providers,
  members:Object.fromEntries(MEMBERS.map(member=>[member,{generation:17,ready:true,workload_sha256:hash(member),
   binding_sha256:hash("scope:"+member)}]))};
 const build=async (value=payload,key=signer.privateKey,canonical=serial(value))=>({
  generation:value.generation,stateSha256:hash(canonical),canonical,
  signature:Buffer.from(await crypto.subtle.sign(signAlg,key,commonReadinessSigningBytes(canonical))).toString("base64url"),
  assertCurrent(witness){assert(!revoked);assert.deepEqual(witness,pointer);},
 });
 const set=async (value=payload,...args)=>{
  gathered=await build(value,...args);
  pointer={generation:gathered.generation,stateSha256:gathered.stateSha256};
  liveMirrors=structuredClone(value.members);
  return gathered;
 };
 await set();
 const controllerSpki=new Uint8Array(await crypto.subtle.exportKey("spki",signer.publicKey));
 const factory=(localWorker="api",overrides={})=>createCommonRuntimeReadinessGate({
  localWorker,release,providers,controllerSpki,controllerKeySha256:hash(controllerSpki),
  acquire:async()=>gathered,observeLocal:()=>liveMirrors[localWorker],...overrides,
 },()=>at);
 return {stamp,payload,factory,build,set,signer,at:value=>{at=value;},lease:()=>gathered,abort:()=>{revoked=true;},
  shiftPointer:value=>{pointer=value;},mirror:(name,row)=>{liveMirrors[name]=row;}};
}
const signal=()=>new AbortController().signal;
test("unmounted and raw controller input cannot authorize a channel",async()=>{
 assert.equal(await createCommonRuntimeReadinessGate()(wanted,signal()),null);
 assert.equal(await createCommonRuntimeReadinessGate({state:"ready"})(wanted,signal()),null);
});
test("each independently observed worker consumes only the same signed generation and expected role/realm",async()=>{
 const f=await fixtures();
 const leases=await Promise.all(MEMBERS.map(role=>f.factory(role)(wanted,signal())));
 for(const lease of leases){
  assert(lease);
  assert.equal(lease.generation,17);
  assert.equal(lease.providerScopeSha256,scope("watch_moments","production").provider_scope_sha256);
  assert.doesNotThrow(lease.assertCurrent);
 }
 const other=await f.factory()({role:"widgetkit",apns_environment:"sandbox"},signal());
 assert.equal(other.providerScopeSha256,scope("widgetkit","sandbox").provider_scope_sha256);
 assert.equal(await f.factory()({role:"watch_smart_stack",apns_environment:"sandbox"},signal()),null);
 assert.equal(await f.factory()({role:"remote_start",apns_environment:"production"},signal()),null);
});
test("controller signature/key mismatch, prior source/tree/Final or malformed wire are denied",async()=>{
 const f=await fixtures();
 assert.equal(await f.factory("api",{controllerKeySha256:hash("not the key")})(wanted,signal()),null);
 await f.set(f.payload,(await newKey()).privateKey);
 assert.equal(await f.factory()(wanted,signal()),null);
 for(const release of [
  {...f.payload.release,relay_source_sha:"9".repeat(40)},
  {...f.payload.release,watch_source_tree:"9".repeat(40)},
  {...f.payload.release,controller_source_tree:"9".repeat(40)},
  {...f.payload.release,final_run_id:"90"},
  {...f.payload.release,assembled_artifact_sha256:hash("not the exact archive")},
 ]){
  await f.set({...f.payload,release});
  assert.equal(await f.factory()(wanted,signal()),null);
 }
 const canonical=serial(f.payload).replace('"generation":17','"generation":16,"generation":17');
 await f.set(f.payload,f.signer.privateKey,canonical);
 assert.equal(await f.factory()(wanted,signal()),null);
});
test("one missing or different mirror, public claim, or mismatched realm/provider denies the whole generation",async()=>{
 const f=await fixtures();
 for(const members of [
  Object.fromEntries(Object.entries(f.payload.members).filter(([id])=>id!=="catalog_writer")),
  {...f.payload.members,watch_broker:{...f.payload.members.watch_broker,generation:16}},
  {...f.payload.members,watch_edge:{...f.payload.members.watch_edge,ready:false}},
 ]){
  await f.set({...f.payload,members});
  assert.equal(await f.factory()(wanted,signal()),null);
 }
 const providers=structuredClone(f.payload.providers);
 const s=providers.find(p=>p.apns_environment==="sandbox");s.provider_scope_sha256=providers[0].provider_scope_sha256;
 await f.set({...f.payload,providers});
 assert.equal(await f.factory()(wanted,signal()),null);
 await f.set({...f.payload,state:"warming"});
 assert.equal(await f.factory()(wanted,signal()),null);
 await f.set();
 f.mirror("api",{...f.payload.members.api,binding_sha256:hash("binding changed")});
 assert.equal(await f.factory()(wanted,signal()),null);
});
test("paused control plane, future or stale generation, lease retirement, time rollback and runtime skew close the held fence",async()=>{
 const f=await fixtures();
 const captured=await f.factory()(wanted,signal());
 assert(captured);
 f.shiftPointer({generation:18,stateSha256:hash("new")});
 assert.throws(captured.assertCurrent);
 assert.equal(await f.factory()(wanted,signal()),null);
 await f.set();
 const bound=await f.factory()(wanted,signal());
 assert(bound);
 f.mirror("api",{...f.payload.members.api,generation:18});
 assert.throws(bound.assertCurrent);
 await f.set();
 const expired=await f.factory()(wanted,signal());
 f.at(f.stamp+5000);
 assert.throws(expired.assertCurrent);
 f.at(f.stamp);
 const monotonic=await f.factory()(wanted,signal());
 f.at(f.stamp-10);
 assert.throws(monotonic.assertCurrent);
 f.at(f.stamp);
 for(const alteration of [{expires_at_ms:f.stamp+25_000},{issued_at_ms:f.stamp+1}]){
  await f.set({...f.payload,...alteration});
  assert.equal(await f.factory()(wanted,signal()),null);
 }
 await f.set();
 const controller=new AbortController();
 const cancelled=await f.factory()(wanted,controller.signal);
 controller.abort();
 assert.throws(cancelled.assertCurrent);
 f.abort();
 assert.equal(await f.factory()(wanted,signal()),null);
});
test("async/poll-instead-of-fence and changed active state digest never qualify",async()=>{
 const f=await fixtures();
 for(const assertCurrent of [async()=>undefined,()=>true,()=>false]){
  assert.equal(await f.factory("api",{acquire:async()=>({...f.lease(),assertCurrent})})(wanted,signal()),null);
 }
 const old=f.lease();
 f.shiftPointer({generation:old.generation,stateSha256:hash("different state")});
 assert.equal(await f.factory()(wanted,signal()),null);
});

/** Standalone real Workerd test of the review gate, never a deployment. */
import assert from "node:assert/strict";
import {createRequire} from "node:module";
import {readFile,mkdtemp,rm} from "node:fs/promises";
import {join,resolve} from "node:path";
import {tmpdir} from "node:os";
import {fileURLToPath} from "node:url";

const repo=resolve(process.argv[2]??".");
const lock=JSON.parse(await readFile(join(repo,"package-lock.json"),"utf8"));
const require=createRequire(createRequire(join(repo,"package.json")).resolve("wrangler"));
assert.equal(require("miniflare/package.json").version,lock.packages["node_modules/wrangler/node_modules/miniflare"].version);
const {Miniflare,Log,LogLevel,convertV4MiniflareOptions}=require("miniflare");
const gate=await readFile(fileURLToPath(new URL("./common-runtime-readiness.mjs",import.meta.url)),"utf8");
const id="6f6ae6b430447369c213500fb11ff22f9d800148", tree="811d1ca7a52e977b406fccd52fe9da47b1dc49ea";
const driver=`
 import {createCommonRuntimeReadinessGate as create,commonReadinessSigningBytes,CHANNELS,MEMBERS} from "./gate.mjs";
 const serial=value=>value===null||typeof value!=="object"?JSON.stringify(value):
  Array.isArray(value)?"["+value.map(serial).join(",")+"]":"{"+Object.keys(value).sort()
    .map(key=>JSON.stringify(key)+":"+serial(value[key])).join(",")+"}";
 const enc=new TextEncoder();
 const hex=async raw=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",typeof raw==="string"?enc.encode(raw):raw)),
  c=>c.toString(16).padStart(2,"0")).join("");
 export default {async fetch(){
  const fixture=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
  const controllerSpki=new Uint8Array(await crypto.subtle.exportKey("spki",fixture.publicKey));
  const keySha=await hex(controllerSpki);
  const release={relay_source_sha:${JSON.stringify(id)},relay_source_tree:${JSON.stringify(tree)},
    watch_source_tree:${JSON.stringify(tree)},controller_source_tree:"a".repeat(40),
    assembled_artifact_sha256:await hex("fixture only"),final_run_id:"48505427839"};
  const providers=[];
  for(const apns_environment of ["production","sandbox"]){
   for(const role of [...CHANNELS,"watch_moments"].sort()){
    if(role==="watch_smart_stack"&&apns_environment==="sandbox")continue;
    providers.push({role,apns_environment,provider_scope_sha256:await hex(apns_environment+role)});
   }
  }
  const members={};
  for(const worker of MEMBERS)members[worker]={generation:7,ready:true,workload_sha256:await hex(worker),
    binding_sha256:await hex("binding:"+worker)};
  const payload={schema_version:1,kind:"integrated_apple_push_readiness_v1",state:"ready",
    generation:7,issued_at_ms:1000,expires_at_ms:6000,release,providers,members};
  const canonical=serial(payload),stateSha256=await hex(canonical);
  const signature=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},fixture.privateKey,commonReadinessSigningBytes(canonical));
  const s=btoa(String.fromCharCode(...new Uint8Array(signature))).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  let generation=7, revocation=false, now=2000;
  const acquire=async()=>({generation:7,stateSha256,canonical,signature:s,assertCurrent(active){
   if(revocation||active.generation!==generation||active.stateSha256!==stateSha256)throw Error("retired");
  }});
  const capture=(worker)=>create({localWorker:worker,release,providers,controllerSpki,
    controllerKeySha256:keySha,acquire,observeLocal:()=>members[worker]},()=>now);
  const desired={role:"watch_moments",apns_environment:"production"};
  const sig=()=>new AbortController().signal;
  const all=await Promise.all(MEMBERS.map(worker=>capture(worker)(desired,sig())));
  const denyWrongWatchRealm=await capture("api")({role:"watch_smart_stack",apns_environment:"sandbox"},sig());
  const denyNoPorts=await create()(desired,sig());
  generation=8;
  const denyStale=await capture("watch_edge")(desired,sig());
  let heldClosed=false;
  try {all[0].assertCurrent();}catch {heldClosed=true;}
  generation=7;
  now=6000;
  const denyExpired=await capture("catalog_writer")(desired,sig());
  return Response.json({exactWorkers:all.filter(Boolean).length,heldClosed,denyWrongWatchRealm:!denyWrongWatchRealm,
    denyNoPorts:!denyNoPorts,denyStale:!denyStale,denyExpired:!denyExpired});
 }};
`;
const root=await mkdtemp(join(tmpdir(),"djc-shared-gate-"));
let runtime, attempted=0;
try{
 const workers=[{name:"gate-proof",modulesRoot:root,compatibilityDate:"2026-06-20",
  compatibilityFlags:["nodejs_compat"],outboundService:()=>{attempted++;return new Response(null,{status:503});},
  modules:[{type:"ESModule",path:join(root,"driver.mjs"),contents:driver},
           {type:"ESModule",path:join(root,"gate.mjs"),contents:gate}]}];
 runtime=new Miniflare({...convertV4MiniflareOptions({workers,log:new Log(LogLevel.NONE),d1Persist:false,durableObjectsPersist:false}),
  host:"127.0.0.1",port:0,enableDevRegistry:false});
 const endpoint=await runtime.ready;
 assert.equal(endpoint.hostname,"127.0.0.1");
 const body=await (await (await runtime.getWorker("gate-proof")).fetch("http://stage.invalid/")).json();
 assert.deepEqual(body,{exactWorkers:5,heldClosed:true,denyWrongWatchRealm:true,denyNoPorts:true,denyStale:true,denyExpired:true});
 assert.equal(attempted,0);
 console.log(JSON.stringify({kind:"offline_common_readiness_workerd_fixture",source:id,tree,...body,provider_egress_attempts:attempted,
  production_eligible:false}));
}finally{await runtime?.dispose();await rm(root,{recursive:true,force:true});}

/** Exact first-bootstrap role modules run on local isolated Workerd only. */
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {join} from "node:path";

const [root,repo]=process.argv.slice(2);
const require=createRequire(createRequire(join(repo,"package.json")).resolve("wrangler"));
const lock=JSON.parse(await readFile(join(repo,"package-lock.json"),"utf8"));
const miniflareVersion=require("miniflare/package.json").version;
assert.equal(miniflareVersion,lock.packages["node_modules/wrangler/node_modules/miniflare"].version);
const {Miniflare,convertV4MiniflareOptions,Log,LogLevel}=require("miniflare");
const pins=JSON.parse(await readFile(join(root,"pins.json"),"utf8"));
const routes=[
 ["GET","/health"], ["GET","/"], ["HEAD","/v1/watch/moments/machine"],
 ["OPTIONS","/v1/watch/moments/machine"], ["POST","/v1/watch/moments/machine"],
 ["POST","/v1/watch/moments/machine/"], ["POST","/v1/push/native/installation/issuer/enrol"],
];
let attempts=0, probeAttempts=0;
const opts=(name,mods,outboundService)=>({name,compatibilityDate:"2026-06-20",
 compatibilityFlags:["nodejs_compat"],modulesRoot:root,outboundService,modules:mods});
const denied=()=>{attempts++;throw Error("actual_module_attempted_outbound");};
const mod=(name,contents)=>({type:"ESModule",path:join(root,name),contents});
const checks={},workers=[];
for(const [role,digest,klass] of pins.modules){
 const file=role+".mjs",bytes=await readFile(join(root,file));
 assert.equal(createHash("sha256").update(bytes).digest("hex"),digest);
 const real=mod(file,bytes.toString("utf8"));
 assert.deepEqual(Buffer.from(real.contents),bytes);
 workers.push(opts(role,[real],denied));
 const inspect=`
 import {DurableObject} from "cloudflare:workers";
 import {${klass} as Actor} from "./${file}";
 export default {fetch(_request, env) {
  return Response.json({durable_object_class: typeof Actor === "function" && Actor.prototype instanceof DurableObject,
                        no_bindings: Reflect.ownKeys(env).length === 0});
 }};
 `;
 workers.push(opts("inspect-"+role,[mod("inspect-"+role+".mjs",inspect),real],denied));
 checks[role]={module_sha256:digest,sqlite_class:klass};
}
workers.push(opts("transport-self-check",[mod("transport-self-check.mjs",`
export default {async fetch() {return fetch("https://bootstrap-egress-self-check.invalid/");}};
`)],()=>{
 probeAttempts++;
 return new Response(null,{status:503,headers:{"cache-control":"no-store"}});
}));
const mf=new Miniflare({...convertV4MiniflareOptions({workers,log:new Log(LogLevel.NONE)}),
 host:"127.0.0.1",port:0,enableDevRegistry:false});
try{
 const addr=await mf.ready;
 assert.equal(addr.hostname,"127.0.0.1");
 for(const [role] of pins.modules){
  const w=await mf.getWorker(role), inspect=await mf.getWorker("inspect-"+role);
  const isClass=await inspect.fetch("http://fixture.invalid/");
  assert.deepEqual(await isClass.json(),{durable_object_class:true,no_bindings:true});
  for(const [method,path] of routes){
   const got=await w.fetch("https://bootstrap-probe.invalid"+path,{method,body:method==="POST"?"{}":undefined});
   assert.equal(got.status,404);
   assert.equal(await got.text(),"");
  }
  checks[role].resolved_durable_object_class=true;
  checks[role].configured_bindings=0;
  checks[role].default_404s=routes.length;
 }
 const self=await mf.getWorker("transport-self-check");
 const s=await self.fetch("http://fixture.invalid/");
 assert.equal(s.status,503);
 assert.equal(probeAttempts,1);
 assert.equal(attempts,0);
 console.log(JSON.stringify({kind:"watch_denied_bootstrap_workerd_qualification_v1",
  evidence_scope:"LOCAL_CLOSED_RUNTIME_ONLY",source_sha:pins.sha,assembly_zip_sha256:pins.zip_sha256,
  assembly_tar_sha256:pins.tar_sha256,miniflare_version:miniflareVersion,workloads:checks,
  module_egress_attempts:attempts,egress_trap_self_checks:probeAttempts,
  hosted_artifact_provenance_authenticated:false,provider_resources_created:false,apple_or_apns_proof:false,production_eligible:false,activation_allowed:false}));
}finally{await mf.dispose();}

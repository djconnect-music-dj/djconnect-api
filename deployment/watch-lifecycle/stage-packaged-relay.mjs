/** Loopback-only Miniflare/Workerd execution. No Wrangler config emitted. */
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {createRequire} from "node:module";
import {readFile} from "node:fs/promises";
import {join} from "node:path";

const [root,repo,mode]=process.argv.slice(2);
assert(["probe","serve"].includes(mode));
const load=async file=>JSON.parse(await readFile(file,"utf8"));
const read=async file=>readFile(join(root,file),"utf8");
const wrangler=createRequire(join(repo,"package.json")).resolve("wrangler");
const require=createRequire(wrangler);
const locked=await load(join(repo,"package-lock.json"));
const mfManifest=require("miniflare/package.json");
assert.equal(mfManifest.version,locked.packages["node_modules/wrangler/node_modules/miniflare"].version);
const {Miniflare,Log,LogLevel,convertV4MiniflareOptions}=require("miniflare");
const plan=await load(join(root,"plan.json"));
const sha=value=>createHash("sha256").update(value).digest("hex");
const stages={
  ask_dj:"/v1/push/ask-dj/outbound/ios/challenge",
  moments:"/v1/push/moments/outbound/ios/challenge",
  widgetkit:"/v1/push/native/installation/issuer/project-widget-role/status",
  live_activity:"/v1/push/live-activity/ordinary/playback-update/challenge",
  watch_smart_stack:"/v1/push/native/installation/issuer/enrol",
  watch_moments_machine:"/v1/watch/moments/machine",
};
const outer=JSON.stringify(["/health",...Object.values(stages)]);
const mux=`
const allow=new Set(${outer});
export default {async fetch(incoming,env){
  const u=new URL(incoming.url);
  if(u.hostname!=="127.0.0.1"||u.search||!allow.has(u.pathname)
    ||(u.pathname==="/health"?incoming.method!=="GET":incoming.method!=="POST"))
    return new Response(null,{status:404});
  // No bearer, Access, cookies or externally supplied recipient data may
  // cross this inspection-only staging ingress.
  if(incoming.headers.has("authorization")||incoming.headers.has("cookie")||incoming.headers.has("cf-access-jwt-assertion"))
    return new Response(null,{status:403});
  let body;
  if(incoming.method==="POST"){
    const reader=incoming.body?.getReader(), parts=[];
    let size=0;
    if(reader){
      while(true){
        const {done,value}=await reader.read();
        if(done)break;
        size+=value.length;
        if(size>4096){await reader.cancel();return new Response(null,{status:413});}
        parts.push(value);
      }
    }
    const bytes=new Uint8Array(size);
    let at=0;
    for(const part of parts){bytes.set(part,at);at+=part.length;}
    body=bytes;
  }
  const watch=u.pathname===${JSON.stringify(stages.watch_moments_machine)};
  const target=(watch?"https://loopback-broker.invalid":"https://api.djconnect.dev")+u.pathname;
  return (watch?env.BROKER:env.API).fetch(new Request(target,{method:incoming.method,headers:{"content-type":"application/json"},body}));
}};`;
const probe=`
export default {async fetch(request,env) {
 if(new URL(request.url).pathname==="/denial-self-check"){
    const response=await fetch("https://egress-denial-probe.invalid/");
    return new Response(null,{status:response.status});
 }
 const calls=[await env.RPC.watchEnrollment("","native_challenge","null"),
  await env.RPC.watchOwnerSnapshot("","{}"),
  await env.RPC.watchPublication("","publication_challenge","{}")];
 return Response.json(calls.map(x=>x.status));
}};`;
let egress=0;
const deny=()=>{egress++;return new Response(null,{status:503,headers:{"cache-control":"no-store"}});};
const options=(name,filename,content,extra={})=>({name,compatibilityDate:"2026-06-20",
  compatibilityFlags:["nodejs_compat"],modulesRoot:root,outboundService:deny,
  modules:[{type:"ESModule",path:join(root,filename),contents:content}], ...extra});
// Exact esbuild output contains helper/constant exports as well as handlers.
 // Workerd validates every top-level entry export as an entrypoint. A separate
 // local-only loader exposes only actual workers/actors without rewriting bytes.
const packaged=async(name,filename,exports,extra={})=>{
 const loader="load-"+filename,contents=`export {${exports}} from "./${filename}";`;
 const source={type:"ESModule",path:join(root,filename),contents:await read(filename)};
 return options(name,loader,contents,{...extra,modules:[{type:"ESModule",path:join(root,loader),contents},source]});
};
const DB="ephemeral-relay-stage";
const db={d1Databases:{DB}};
const flags={NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_ALERT_CONSENT_ENABLED:"1",ORDINARY_ASK_DJ_ENABLED:"1",
 ORDINARY_MOMENTS_ENABLED:"1",ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED:"1",ORDINARY_ACTIVITYKIT_ENABLED:"1",
 PROJECT_RELEASE_CATALOG_AUTHORITY:sha("non-credential synthetic catalogue selection with no approved rows")};
const workerConfig=[
 options("stage-loopback","mux.mjs",mux,{serviceBindings:{API:"stage-api",BROKER:"stage-broker"}}),
 await packaged("stage-api","api.mjs","default",{...db,bindings:flags}),
 await packaged("stage-broker","watch-broker.mjs","default,WatchMachineBrokerReplayActor",
  {...db,durableObjects:{WATCH_MACHINE_BROKER_REPLAY:{className:"WatchMachineBrokerReplayActor",useSQLite:true}},
   serviceBindings:{STAGE_EDGE:"stage-edge"}}),
 await packaged("stage-edge","watch-edge.mjs","default",
  {serviceBindings:{STAGE_RPC:{name:"stage-authority",entrypoint:"WatchMomentRpc"}}}),
 await packaged("stage-authority","watch-authority.mjs","default,WatchMomentRpc,WatchMomentOwner",
  {...db,durableObjects:{WATCH_MOMENTS_OWNER:{className:"WatchMomentOwner",useSQLite:true}}}),
 options("stage-internal","private-probe.mjs",probe,{serviceBindings:{RPC:{name:"stage-authority",entrypoint:"WatchMomentRpc"}}}),
];
const settings=convertV4MiniflareOptions({workers:workerConfig,durableObjectsPersist:false,d1Persist:false,log:new Log(LogLevel.NONE)});
let runtime;
try{
  runtime=new Miniflare({...settings,host:"127.0.0.1",port:0,enableDevRegistry:false});
  const base=await runtime.ready;
  assert.equal(base.hostname,"127.0.0.1");
  const d=await runtime.getD1Database("DB","stage-api");
  await d.prepare("CREATE TABLE rehearsal_migration_ledger(name TEXT PRIMARY KEY, sha TEXT NOT NULL)").run();
  for(const item of plan.migrations){
    assert(item.sql.length>0);
    for(const sql of item.sql) await d.prepare(sql).run();
    await d.prepare("INSERT INTO rehearsal_migration_ledger VALUES(?,?)").bind(item.name,item.sha256).run();
  }
  const ledgers=[];
  for(const worker of ["stage-api","stage-broker","stage-authority"]){
    const same=await runtime.getD1Database("DB",worker);
    const rows=(await same.prepare("SELECT name,sha FROM rehearsal_migration_ledger ORDER BY name").all()).results;
    assert.deepEqual(rows,plan.migrations.map(({name,sha256})=>({name,sha:sha256})));
    const zero=await same.prepare("SELECT count(*) n FROM apple_project_push_releases").first();
    assert.equal(zero.n,0);
    ledgers.push(rows.length);
  }
  if(mode==="probe"){
    const http=(path,body,headers)=>fetch(new URL(path,base),body===undefined?undefined:
     {method:"POST",body:JSON.stringify(body),headers});
    const health=await http("/health");
    assert.equal(health.status,200);
    const stat=await health.json();
    assert.equal(stat.release_sha,plan.source);
    assert.equal(stat.runtime,"cloudflare_worker");
    const statuses={};
    for(const [role,path] of Object.entries(stages)){
      const answer=await http(path,role==="watch_smart_stack"?{project_release_platform:"watchos"}:{});
      statuses[role]=answer.status;
      if(role==="watch_moments_machine") assert.equal(answer.status,404);
      else assert([400,401,403,503].includes(answer.status),role+":"+answer.status);
    }
    const unauthorizedHeaders=await http(stages.widgetkit,{},{"authorization":"Bearer not-a-real-credential"});
    assert.equal(unauthorizedHeaders.status,403);
    assert.equal((await http("/__private/watch",{})).status,404);
    assert.equal((await http(stages.widgetkit,"A".repeat(4097))).status,413);
    const edge=await runtime.getWorker("stage-edge");
    assert.equal((await edge.fetch("https://loopback-edge.invalid/v1/watch/moments/machine",{method:"POST",body:"{}"})).status,404);
    const internal=await runtime.getWorker("stage-internal");
    const privateProbe=await internal.fetch("http://stage-internal.invalid/");
    assert.deepEqual(await privateProbe.json(),[403,403,403]);
    for(const table of ["native_installation_project_widget_roles","shared_watch_moment_owners_v1","ordinary_activity_update_attempts"]){
      assert.equal((await d.prepare("SELECT count(*) n FROM "+table).first()).n,0);
    }
    assert.equal(egress,0);
    const selfCheck=await internal.fetch("http://stage-internal.invalid/denial-self-check");
    assert.equal(selfCheck.status,503);
    assert.equal(egress,1); // reserved .invalid interception, never DNS/provider egress
    console.log(JSON.stringify({kind:"loopback_packaged_relay_negative_smoke",source:plan.source,final:plan.final_run,
     package_sha256:plan.package_sha256,loopback_only:true,compiled_workers:4,restored_migrations:ledgers[0],
     isolated_d1_views:ledgers.length,authorized_surface_rows:0,provider_egress_attempts:egress-1,synthetic_outbound_denials:1,health:200,
     closed_routes:statuses,edge_closed:404,private_rpc_closed:[403,403,403],production_eligible:false}));
  }else{
    console.log(JSON.stringify({kind:"loopback_packaged_relay_listener",source:plan.source,loopback:base.href,
     production_eligible:false,provider_egress:"always_denied"}));
    await new Promise(resolve=>{process.once("SIGINT",resolve);process.once("SIGTERM",resolve);});
  }
}finally{await runtime?.dispose();}

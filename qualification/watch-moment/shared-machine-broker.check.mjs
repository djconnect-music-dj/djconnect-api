/** Real signed Core machine proof and actual migrated SQLite; only platform and provider absent. */
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {test} from "node:test";
import {readFile} from "node:fs/promises";
import {createHash} from "node:crypto";
import {build} from "esbuild";
const compiled=await build({stdin:{resolveDir:process.cwd(),contents:`
 export {createSharedWatchMachineBroker,default as closed} from "./src/watch-lifecycle/shared-watch-machine-broker.ts";
 export {createClosedWatchBrokerBridge} from "./src/watch-lifecycle/shared-watch-broker-bridge.ts";
 export {reserveWatchBrokerProof} from "./src/watch-lifecycle/shared-watch-broker-replay.ts";
 export {createD1WatchMomentAuthority,createWatchBrokerRoutePreflight,sharedWatchMachineSigningBytes,sharedWatchOwnerRequestDigest} from "./src/watch-lifecycle/shared-watch-moment-runtime.ts";
 export {protectedWatchMomentDispatchAudience,protectedWatchMomentActorRequestSha256} from "./src/watch-lifecycle/protected-moment-dispatcher.ts";
 export {canonical} from "./src/surface-push/wire.ts";`},write:false,bundle:true,platform:"node",format:"esm",target:"es2024",
 banner:{js:'import {createRequire} from "node:module"; const require=createRequire(process.cwd()+"/package.json");'},
 plugins:[{name:"test-platform",setup(p){
   p.onResolve({filter:/^cloudflare:workers$/},()=>({path:"test-classes",namespace:"test-platform"}));
   p.onLoad({filter:/.*/,namespace:"test-platform"},()=>({contents:"export class DurableObject{};export class WorkerEntrypoint{};"}));
 }}]});
const m=await import("data:text/javascript;base64,"+Buffer.from(compiled.outputFiles[0].contents).toString("base64"));
const sha=value=>createHash("sha256").update(value).digest("hex");
test("broker authenticates two actual enrolled Watch machine keys and commits replay before project egress",async()=>{
 const sql=new DatabaseSync(":memory:"),replaySql=new DatabaseSync(":memory:");
 const original=globalThis.fetch;
 globalThis.fetch=()=>{throw Error("actual network forbidden");};
 try{
  for(const name of ["0001_initial.sql","0002_install_tokens.sql","0003_encrypt_apns_tokens.sql",
   "0012_watch_lifecycle.sql","0042_shared_watch_moment_owners.sql"])
   sql.exec(await readFile(new URL("../../migrations/"+name,import.meta.url),"utf8"));
  const now=Date.now(), h=c=>c.repeat(64), parties=[];
  for(const [suffix,realm] of [["A","sandbox"],["B","production"]]){
   const keys=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
   const der=Buffer.from(await crypto.subtle.exportKey("spki",keys.publicKey));
   const install="ha-"+suffix, credential="cred-"+suffix,haUser=h(suffix.toLowerCase()), device="djconnect-watchos-ABCDEF12345"+suffix,
    receipt=h(suffix==="A"?"c":"d"),fingerprint=sha(der);
   sql.prepare("INSERT INTO install_tokens(id,ha_install_id,ha_user_hash,token_hash,token_prefix) VALUES(?,?,?,?,?)")
    .run(credential,install,haUser,credential,"fixture");
   sql.prepare("INSERT INTO watch_lifecycle_issuer VALUES(?,?,?,?,?,?)")
    .run(install,2,fingerprint,"watch-lifecycle",1,der.toString("hex"));
   sql.prepare(`INSERT INTO watch_lifecycle_preference
    (installation,receiver,incarnation,epoch,revision,enabled,sealed,retired,operation,body_hash)
    VALUES(?,?,?,2,2,1,0,0,'on',?)`).run(install,"receiver-"+suffix,"incarnation",h("f"));
   sql.prepare(`INSERT INTO registrations
    (id,ha_install_id,ha_user_hash,device_id,client_type,apns_token_hash,apns_environment,topic,app_bundle_id)
    VALUES(?,?,?,?, 'watchos',?,?, 'dev.djconnect.ios.watch','dev.djconnect.ios.watch')`).run("registration-"+suffix,install,haUser,device,h("e"),realm);
   sql.prepare("INSERT INTO shared_watch_moment_owners_v1 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
    .run(credential,install,1,"receiver-"+suffix,"incarnation",2,fingerprint,h("1"),"f51a8427-1707-40f2-ade6-8a01c53768a5",
     "2".repeat(32),haUser,device,realm,"41124",receipt,now+60_000);
   parties.push({install,credential,haUser,device,receipt,realm,keys});
  }
  const db={prepare(code){return {bind(...args){return {async all(){return {results:sql.prepare(code).all(...args)};}};}};}};
  let ownerCurrent=true,scopeCurrent=true,releaseCurrent=true;
  const authority=m.createD1WatchMomentAuthority({DB:db,WATCH_MOMENTS_OWNER:{}},{
   assertEnabled(){if(!scopeCurrent)throw Error("deployment closed");},
   async readRelease(digest){
    const p=parties.find(x=>x.receipt===digest);
    if(!p||!releaseCurrent)return null;
    return {role:"watch_moment_alert",expiresAtMs:now+50_000,assertCurrent(){if(!releaseCurrent)throw Error("released retired");},
     release:{platform:"watchos",bundle_id:"dev.djconnect.ios.watch",team_id:"ZEML4LPXH4",signed_build:"41124",
      distribution:p.realm==="sandbox"?"development":"testflight",apns_environment:p.realm,protected_release_receipt_sha256:p.receipt}};
   },
   captureOwnerFence(){return ()=>{if(!ownerCurrent)throw Error("owner retired");};},
   providerFetch(){throw Error("APNs prohibited");},
  });
  const storage={sql:{exec(code,...bind){
   const stmt=replaySql.prepare(code);
   if(/SELECT|RETURNING/.test(code)&&!/^(INSERT OR IGNORE INTO watch_broker_clock)/.test(code)){
    const rows=stmt.all(...bind);return {toArray:()=>rows,one:()=>rows[0]};
   }
   stmt.run(...bind);return {toArray:()=>[]};
  }}, transactionSync(callback){
   replaySql.exec("BEGIN IMMEDIATE");
   try{const x=callback();replaySql.exec("COMMIT");return x;}
   catch(e){replaySql.exec("ROLLBACK");throw e;}
  }};
  let sends=0,expectedRaw,secretReads=0,bounce=false;
  const upstream="https://protected-edge.example.invalid/v1/watch/moments/machine",
   endpoint="https://project-broker.example.invalid/v1/watch/moments/machine";
  const broker=m.createSharedWatchMachineBroker({endpoint,edgeEndpoint:upstream,
   verify:authority.verifyBrokerEnvelope.bind(authority), assertCurrent(){if(!scopeCurrent)throw Error("closed");},
   replay:{async claim(s,r,e){return m.reserveWatchBrokerProof(storage,s,r,e);}},
   async accessIdentity(){secretReads++;return {clientId:"c".repeat(32)+".access",clientSecret:"Fixture-Only-Not-A-Key-".repeat(3)};},
   async fetchEdge(url,init){
    sends++;assert.equal(url,upstream);assert.equal(init.redirect,"manual");
    assert.equal(Buffer.from(init.body).toString("utf8"),expectedRaw);
    assert.deepEqual(Object.keys(init.headers).sort(),["accept","accept-encoding","cf-access-client-id","cf-access-client-secret","content-type"]);
    if(bounce)return new Response("",{status:307,headers:{location:"https://incorrect.invalid"}});
    return Response.json({state:"ok"},{headers:{"set-cookie":"discard=secret","x-edge-internal":"discard"}});
   }});
  const signed=async(p,action,body,key=p.keys.privateKey,changes={})=>{
   const request_sha256=action==="owner_snapshot"?await m.sharedWatchOwnerRequestDigest(body):await m.protectedWatchMomentActorRequestSha256(action,body);
   const payload={version:1,installation:p.install,credential_id:p.credential,machine_generation:1,action,
    request_sha256,issued_at_ms:now,submit_before_ms:now+22_000,...changes};
   const sig=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key,m.sharedWatchMachineSigningBytes(payload));
   return {version:1,action,proof:"v1."+Buffer.from(m.canonical(payload)).toString("base64url")+"."+Buffer.from(sig).toString("base64url"),wire:m.canonical(body)};
  };
  const submit=(body,headers={})=>{
   expectedRaw=typeof body==="string"?body:m.canonical(body);
   return broker(new Request(endpoint,{method:"POST",body:expectedRaw,headers:{"content-type":"application/json",...headers}}));
  };
  const snap=(p,c)=>({version:1,device_id:p.device,client_nonce:Buffer.alloc(32,c).toString("base64url")});
  const event=(p,moment)=>({version:"djc-watch-moment/1",event_type:"dj_moment_published",event_id:"fixture-event-"+moment,ha_install_id:p.install,
   ha_user_hash:p.haUser,device_id:p.device,session_id:"fixture-session",moment_id:moment,
   created_at_ms:now,expires_at_ms:now+20_000,locale:"nl"});
  const [a,b]=parties;
  const snapshotA=await signed(a,"owner_snapshot",snap(a,1));
  assert.equal((await m.closed.fetch(new Request(endpoint),{})).status,404);
  assert.equal((await submit(snapshotA,{authorization:"Bearer bogus"})).status,403);
  assert.equal((await submit(snapshotA,{"cf-access-client-secret":"not-a-client-field"})).status,403);
  assert.equal((await submit(await signed(a,"owner_snapshot",snap(b,2)))).status,403);
  assert.equal((await submit(await signed(a,"owner_snapshot",snap(a,3),b.keys.privateKey))).status,403);
  assert.equal((await submit(await signed(a,"owner_snapshot",snap(a,4),a.keys.privateKey,{machine_generation:2}))).status,403);
  assert.equal((await submit(await signed(a,"publication_challenge",event(b,"wrong-owner")))).status,403);
  assert.equal(sends,0);assert.equal(secretReads,0);
  for(const x of parties){
   const known=await signed(x,"owner_snapshot",snap(x,1));
   const raw="{ "+Object.entries(known).map(([k,v])=>JSON.stringify(k)+": "+JSON.stringify(v)).join(", ")+" }";
   const reply=await submit(raw);
   assert.equal(reply.status,200);assert.equal(reply.headers.get("set-cookie"),null);
   assert.equal(reply.headers.get("x-edge-internal"),null);
   // A valid differently encoded ECDSA signature over the same signed claims is a replay too.
   assert.equal((await submit(await signed(x,"owner_snapshot",snap(x,1)))).status,403);
   assert.equal((await submit(await signed(x,"pre_key_scope",Buffer.alloc(32,9).toString("base64url")))).status,200);
   assert.equal((await submit(await signed(x,"publication_challenge",event(x,"owned-"+x.install)))).status,200);
  }
  sql.prepare("UPDATE watch_lifecycle_preference SET enabled=0 WHERE installation=?").run(a.install);
  assert.equal((await submit(await signed(a,"publication_challenge",event(a,"after-off")))).status,403);
  const old=await signed(a,"owner_snapshot",snap(a,5));
  ownerCurrent=false;assert.equal((await submit(old)).status,403);ownerCurrent=true;
  releaseCurrent=false;assert.equal((await submit(old)).status,403);releaseCurrent=true;
  sql.prepare("UPDATE shared_watch_moment_owners_v1 SET retired=1 WHERE installation=?").run(a.install);
  assert.equal((await submit(old)).status,403);
  bounce=true;
  const b2=await signed(b,"owner_snapshot",snap(b,5));
  assert.equal((await submit(b2)).status,503);
  assert.equal((await submit(b2)).status,403); // unknown is not repeatable
  assert.equal(sends,7);assert.equal(secretReads,sends);
  const domain="https://fixture-broker.djconnect.dev/v1/watch/moments/machine";
  const revision=()=>({endpoint:domain,clientId:"c".repeat(32)+".access",revisionSha256:h("9"),
    expiresAtMs:now+25_000,assertCurrent(){if(!scopeCurrent)throw Error("closed");}});
  let selection=revision(), bridgeReads=0, bridgeSends=0, changeDuringRead=false;
  const env={DB:db};
  assert.equal(m.createClosedWatchBrokerBridge()(env),null);
  const selectBridge=m.createClosedWatchBrokerBridge({
   select:(seen)=>{assert.equal(seen,env);return selection;},
   async readSecret(seen,rev,signal){
    assert.equal(seen,env);assert.equal(rev,h("9"));assert.equal(signal.aborted,false);
    bridgeReads++;
    const claims=replaySql.prepare("SELECT count(*) AS n FROM watch_broker_claims").get().n;
    assert.equal(claims,7+bridgeReads); // private recipient reached only after real SQLite commits the claim
    if(changeDuringRead)selection={...selection,revisionSha256:h("8")};
    return "Fixture-Only-Not-A-Key-".repeat(3);
   },
   async fetchEdge(url,init){
    bridgeSends++;assert.equal(url,"https://watch-machine-edge.djconnect.dev/v1/watch/moments/machine");
    assert.equal(init.redirect,"manual");assert.equal(init.headers["cf-access-client-id"],selection.clientId);
    return Response.json({state:"ok"});
   },
  });
  const bridged = async(value)=>{
   const current=selectBridge(env);
   const request=new Request(domain,{method:"POST",body:m.canonical(value),headers:{"content-type":"application/json"}});
   return m.createSharedWatchMachineBroker(current?{...current,prepareRoute:m.createWatchBrokerRoutePreflight(env),
    replay:{async claim(s,r,e){return m.reserveWatchBrokerProof(storage,s,r,e);}}}:undefined)(request);
  };
  assert.equal((await bridged(await signed(b,"owner_snapshot",snap(b,9),a.keys.privateKey))).status,403);
  let frame=await signed(b,"owner_snapshot",snap(b,9));
  assert.equal((await bridged(frame)).status,200);
  assert.equal((await bridged(frame)).status,403);
  assert.deepEqual([bridgeReads,bridgeSends],[1,1]);
  changeDuringRead=true;
  frame=await signed(b,"owner_snapshot",snap(b,10));
  assert.equal((await bridged(frame)).status,403);
  changeDuringRead=false;selection=revision();
  assert.equal((await bridged(frame)).status,403);
  assert.deepEqual([bridgeReads,bridgeSends],[2,1]);
  selection={...selection,endpoint:"https://api.djconnect.dev/v1/watch/moments/machine"};
  assert.equal((await bridged(frame)).status,404);

 }finally{sql.close();replaySql.close();globalThis.fetch=original;}
});

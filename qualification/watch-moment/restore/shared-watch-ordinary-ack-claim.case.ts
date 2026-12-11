import {env, runInDurableObject} from "cloudflare:test";
import {expect, it} from "vitest";
import initial from "../../../migrations/0001_initial.sql?raw";
import install from "../../../migrations/0002_install_tokens.sql?raw";
import optIn from "../../../migrations/0019_app_moment_opt_in.sql?raw";
import owners from "../../../migrations/0021_app_moment_owner.sql?raw";
import revoke from "../../../migrations/0024_ordinary_push_revocations.sql?raw";
import capability from "../../../migrations/0025_ordinary_push_receipt_capability.sql?raw";
import protectedWrites from "../../../migrations/0039_protected_watch_registration_writes.sql?raw";
import staging from "../../../migrations/0045_watch_ordinary_ack_staging.sql?raw";
import {canonical} from "../../../src/surface-push/wire";
import {sha256Hex} from "../../../src/crypto";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {createWatchOrdinaryAckClaim} from "../../../src/watch-lifecycle/shared-watch-ordinary-ack-claim";
import {createWatchIndependentCoreAckVerifier,watchCoreAckAnchorSchema} from "../../../src/watch-lifecycle/shared-watch-core-ack-verifier";
import {createWatchOrdinaryAckReader} from "../../../src/watch-lifecycle/shared-watch-ordinary-ack-reader";
import {upsertRegistration} from "../../../src/repositories/registrations";
import type {RegisterRequest} from "../../../src/types";

it("records only the same ordinary committed write and compares it again at the real D1 claim", async()=>{
 const db=(env as unknown as {DB:D1Database}).DB;
 for(const schema of [initial,install,optIn,owners,revoke,capability,protectedWrites,staging]){
  const statements=schema.replace(/^\s*--[^\n]*$/gm,"").trim()
   .split(/;\s*(?=CREATE|ALTER|DROP|$)/).map(s=>s.trim()).filter(Boolean);
  for(const sql of statements)await db.prepare(sql).run();
 }
 const scope={installation:"ordinary-ack-install",receiver:"ordinary-ack-physical-watch",
  incarnation:"pair-incarnation",epoch:1,key_fingerprint:"a".repeat(64)};
 const owner="b".repeat(64), credential="ordinary-ack-credential";
 const stock={APNS_TOPIC_IOS:"dev.djconnect.ios",APNS_TOPIC_MACOS:"dev.djconnect.macos",
  APNS_TOPIC_WATCHOS:"dev.djconnect.ios.watch",APNS_ENVIRONMENT:"production" as const,
  APNS_TOKEN_ENCRYPTION_KEY:btoa("0123456789abcdef0123456789abcdef")};
 const input:RegisterRequest={ha_install_id:scope.installation,ha_user_hash:owner,device_id:"djconnect-watchos-ABCDEF123456",
  apns_token:"d".repeat(64),app_bundle_id:stock.APNS_TOPIC_WATCHOS,apns_environment:"production",client_type:"watchos",
  categories:[],registration_receipt_version:1};
 await db.prepare("INSERT INTO install_tokens(id,ha_install_id,ha_user_hash,token_hash,token_prefix) VALUES(?,?,?,?,?)")
  .bind(credential,scope.installation,owner,"e".repeat(64),"fixture-only").run();
 const capture=(operation:string)=>({operation,installation:scope.installation,ownerHash:owner,deviceId:input.device_id});
 const receipts=()=>db.prepare("SELECT COUNT(*) AS n FROM watch_ordinary_ack_receipts_v1").first<number>("n");
 expect(await upsertRegistration(db,stock,{...input,categories:["ask_dj"]},credential,capture("wrong-role"))).toBeNull();
 const plain=await upsertRegistration(db,stock,input,credential);
 expect(plain).not.toHaveProperty("privateWatchAckOperation");
 expect(await receipts()).toBe(0);
 const private1=await upsertRegistration(db,stock,input,credential,capture("private-ordinary-one"));
 expect(private1?.id).toBe(plain?.id);
 expect(private1?.privateWatchAckOperation).toBe("private-ordinary-one");
 expect(await receipts()).toBe(1);
 const first=await db.prepare("SELECT * FROM watch_ordinary_ack_receipts_v1 WHERE operation=?")
  .bind(private1?.privateWatchAckOperation).first<Record<string,unknown>>();
 const actualNonce=await db.prepare("SELECT apns_token_nonce AS nonce FROM registrations WHERE id=?")
  .bind(private1?.id).first<string>("nonce");
 expect(first?.nonce_sha256).toBe(await sha256Hex(actualNonce!));
 expect(canonical(first)).not.toContain(actualNonce);
 expect(canonical(first)).not.toContain(input.apns_token);

 const namespace=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const stub=namespace.get(namespace.idFromName((await watchRestoreActorName(scope))!));
 await runInDurableObject(stub,async(_instance,state)=>{
  const signalReader=new AbortController().signal;
  const readIntent={operation:first!.operation as string}, challenge=Symbol("independent fixture reader");
  state.storage.sql.exec("CREATE TABLE fixture_reader_current (active INTEGER NOT NULL)");
  state.storage.sql.exec("INSERT INTO fixture_reader_current VALUES (1)");
  const base={...readIntent,purpose:"core_fresh_watch_ordinary_ack_reader_v1" as const,scope,
   registrationId:private1!.id,tokenSha256:first!.token_sha256 as string,ownerHash:owner,deviceId:input.device_id,
   credentialId:credential,expiresMs:Date.now()+25_000,
   assertCurrent(){if(state.storage.sql.exec("SELECT active FROM fixture_reader_current").one().active!==1)
    throw Error("independent reader revoked");}};
  const makeReader=(database=db,fields:Partial<typeof base>={})=>createWatchOrdinaryAckReader({
   db:database,actor:state,namespace,async verifyReader(opaque){return opaque===challenge?{...base,...fields}:null;}});
  expect(await createWatchOrdinaryAckReader()(readIntent,challenge,signalReader)).toBeNull();
  expect(await makeReader()(readIntent,{},signalReader)).toBeNull();
  expect(await makeReader()({operation:"other-operation"},challenge,signalReader)).toBeNull();
  expect(await makeReader(db,{scope:{...scope,receiver:"foreign-receiver"}})(readIntent,challenge,signalReader)).toBeNull();
  expect(await makeReader(db,{registrationId:"other-registration"})(readIntent,challenge,signalReader)).toBeNull();
  expect(await makeReader(db,{tokenSha256:"2".repeat(64)})(readIntent,challenge,signalReader)).toBeNull();
  expect(await makeReader(db,{assertCurrent:async()=>{}})(readIntent,challenge,signalReader)).toBeNull();
  expect(await makeReader(db,{expiresMs:Date.now()-1})(readIntent,challenge,signalReader)).toBeNull();
  const read=await makeReader()(readIntent,challenge,signalReader);
  expect(read).toEqual([first,await sha256Hex(canonical(["DJC-WATCH-PRIVATE-ORDINARY-ACK-RECEIPT-V1",first]))]);
  expect(canonical(read)).not.toContain(actualNonce);
  expect(canonical(read)).not.toContain(input.apns_token);
  const midReadWithdrawal=new Proxy(db,{get(target,property){
   if(property!=="prepare")return Reflect.get(target,property,target);
   return (query:string)=>({bind(...values:unknown[]){return {async first(){
    const exact=await target.prepare(query).bind(...values).first();
    expect(exact).not.toBeNull();
    state.storage.sql.exec("UPDATE fixture_reader_current SET active=0");
    return exact;
   }};}});
  }}) as D1Database;
  expect(await makeReader(midReadWithdrawal)(readIntent,challenge,signalReader)).toBeNull();
  expect(await makeReader()(readIntent,challenge,signalReader)).toBeNull();
  state.storage.sql.exec("UPDATE fixture_reader_current SET active=1");
  const algorithm={name:"ECDSA",namedCurve:"P-256"};
  const key=await crypto.subtle.generateKey(algorithm,true,["sign","verify"]);
  const foreign=await crypto.subtle.generateKey(algorithm,false,["sign","verify"]);
  const signal=new AbortController().signal;
  const {x,y}=await crypto.subtle.exportKey("jwk",key.publicKey);
  const publicKey={kty:"EC",crv:"P-256",x:x!,y:y!} as const;
  const fingerprintSha256=await sha256Hex(canonical(publicKey));
  const kid="independent-core-role";
  const corePair={pair_binding:"f".repeat(64),pair_generation:"01234567-89ab-4cde-8f01-234567890123",
   profile_binding:"a".repeat(32)};
  const anchor=canonical(["DJC-WATCH-CORE-ORDINARY-ACK-ANCHOR-V1",kid,fingerprintSha256,scope,owner,input.device_id,
   credential,1,corePair]);
  const envelope=async(body:string,keyToUse:CryptoKey=key.privateKey)=>{
   const bytes=new TextEncoder().encode(canonical(["DJC-WATCH-CORE-ORDINARY-ACK-WITNESS-V1",kid,body]));
   const sig=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},keyToUse,bytes);
   const signature=btoa(String.fromCharCode(...new Uint8Array(sig))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
   return {kid,body,signature};
  };
  const signed=async(row:Record<string,unknown>,operation:string,keyToUse:CryptoKey=key.privateKey,changes={})=>{
   const issued=Date.now();
   const intent={operation,receipt:row.operation as string};
   const body=canonical({v:1,...intent,receipt_sha256:await sha256Hex(canonical([
    "DJC-WATCH-PRIVATE-ORDINARY-ACK-RECEIPT-V1",row])),nonce_sha256:row.nonce_sha256,scope,
    owner_hash:owner,device:input.device_id,credential,machine_generation:1,core_pair:corePair,
    issued_ms:issued,submit_before_ms:issued+20_000,...changes});
   return {intent,...await envelope(body,keyToUse)};
  };
  type Signed=Awaited<ReturnType<typeof signed>>;
  const resolve=createWatchIndependentCoreAckVerifier({actor:state,namespace},{kid,publicKey,fingerprintSha256});
  const submit=(run:ReturnType<typeof createWatchOrdinaryAckClaim>,value:Signed)=>run(
   value.intent,{kid:value.kid,body:value.body,signature:value.signature},signal);
  const local=(database=db)=>createWatchOrdinaryAckClaim({actor:state,namespace,db:database,verifyHostWitness:resolve});
  expect(await submit(local(),await signed(first!,"claim-first"))).toBe("denied"); // no anchor
  state.storage.sql.exec(watchCoreAckAnchorSchema);
  state.storage.sql.exec("INSERT INTO watch_core_ack_anchor_v1 VALUES (1,1,'active',?)",anchor);
  const valid=await signed(first!,"claim-first");
  expect(await resolve({...await envelope(" "+valid.body)},valid.intent,signal)).toBeNull();
  expect(await resolve({...await envelope(valid.body.replace(/^{/,'{"v":1,'))},valid.intent,signal)).toBeNull();
  expect(await resolve({...await envelope(valid.body),publicKey},valid.intent,signal)).toBeNull();
  expect(await resolve(await envelope(valid.body),{...valid.intent,receipt:"foreign-receipt"},signal)).toBeNull();
  expect(await submit(local(),await signed(first!,"claim-first",key.privateKey,{machine_generation:2}))).toBe("denied");
  expect(await submit(local(),await signed(first!,"claim-first",key.privateKey,{nonce_sha256:"1".repeat(64)}))).toBe("denied");
  expect(await submit(local(),await signed(first!,"claim-first",key.privateKey,{submit_before_ms:Date.now()-1}))).toBe("denied");
  expect(await submit(local(),await signed(first!,"claim-first",foreign.privateKey))).toBe("denied");
  expect(await submit(local(),await signed(first!,"claim-first"))).toBe("staged_non_delivery");
  expect(await submit(local(),await signed(first!,"another-claim"))).toBe("denied"); // same ACK cannot be staged twice
  expect(await db.prepare("SELECT COUNT(*) AS n FROM watch_ordinary_ack_claims_v1").first<number>("n")).toBe(1);

  const private2=await upsertRegistration(db,stock,input,credential,capture("private-ordinary-two"));
  const row=await db.prepare("SELECT * FROM watch_ordinary_ack_receipts_v1 WHERE operation=?")
   .bind(private2?.privateWatchAckOperation).first<Record<string,unknown>>();
  const rotating=new Proxy(db,{get(target,property){
   if(property!=="prepare")return Reflect.get(target,property,target);
   return (query:string)=>{
    const statement=target.prepare(query);
    if(!query.includes("INSERT OR IGNORE INTO watch_ordinary_ack_claims_v1"))return statement;
    return {bind(...values:unknown[]){return {async first(){
     // Timing only: real ordinary re-ACK changes the nonce without changing the registration ID.
     expect((await upsertRegistration(db,stock,input,credential))?.id).toBe(private2?.id);
     return statement.bind(...values).first();
    }};}};
   };
  }}) as D1Database;
  expect(await submit(local(rotating),await signed(row!,"claim-race"))).toBe("denied");
  const rotatedIntent={operation:(row!.operation as string)};
  expect(await makeReader(db,rotatedIntent)(rotatedIntent,challenge,signalReader)).toBeNull();
  expect(await submit(local(),await signed(row!,"claim-race-fresh-proof"))).toBe("denied");
  expect(await db.prepare("SELECT COUNT(*) AS n FROM watch_ordinary_ack_claims_v1").first<number>("n")).toBe(1);
  const private3=await upsertRegistration(db,stock,input,credential,capture("private-ordinary-three"));
  const third=await db.prepare("SELECT * FROM watch_ordinary_ack_receipts_v1 WHERE operation=?")
   .bind(private3?.privateWatchAckOperation).first<Record<string,unknown>>();
  const interrupted=new Proxy(db,{get(target,property){
   if(property!=="prepare")return Reflect.get(target,property,target);
   return (query:string)=>{
    const statement=target.prepare(query);
    if(!query.includes("INSERT OR IGNORE INTO watch_ordinary_ack_claims_v1"))return statement;
    return {bind(...values:unknown[]){return {async first(){
     const persisted=await statement.bind(...values).first();
     expect(persisted).toEqual({operation:"claim-ambiguous"});
     state.storage.sql.exec("UPDATE watch_core_ack_anchor_v1 SET revision=2,state='withdrawn'");
     return persisted;
    }};}};
   };
  }}) as D1Database;
  expect(await submit(local(interrupted),await signed(third!,"claim-ambiguous"))).toBe("outcome_unknown");
  expect(state.storage.sql.exec("SELECT state FROM watch_ordinary_ack_actor_claim_v1 WHERE operation='claim-ambiguous'")
   .one().state).toBe("reserved");
  expect(await submit(local(),await signed(third!,"claim-after-withdrawal"))).toBe("denied");
  // A new independently provisioned revision may resume distinct work. It cannot reset replay.
  state.storage.sql.exec("UPDATE watch_core_ack_anchor_v1 SET revision=3,state='active'");
  expect(await submit(local(),await signed(third!,"claim-ambiguous"))).toBe("denied");
  expect(await submit(local(),await signed(third!,"claim-ambiguous-relabel"))).toBe("denied");
  expect(await db.prepare("SELECT COUNT(*) AS n FROM watch_ordinary_ack_claims_v1").first<number>("n")).toBe(2);
  state.storage.sql.exec("UPDATE watch_core_ack_anchor_v1 SET revision=4,state='withdrawn'");
  expect(await submit(local(),await signed(first!,"claim-after-withdrawal"))).toBe("denied");
 });
});

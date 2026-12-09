import {env,runInDurableObject} from "cloudflare:test";
import {expect,it,vi} from "vitest";
import schema from "../../../src/watch-lifecycle/preference-schema.sql?raw";
import installSchema from "../../../migrations/0002_install_tokens.sql?raw";
import {issueInstallToken} from "../../../src/repositories/installTokens";
import {base64Url,sha256Hex} from "../../../src/crypto";
import {canonical} from "../../../src/surface-push/wire";
import {createOwnedWatchPreference} from "../../../src/watch-lifecycle/owned-preference";
import {createProtectedWatchMomentPreKeySigner,watchMomentPreKeyAudience,watchMomentPreKeyScopeSigningBytes,
 type ProtectedWatchMomentPreKeyAdmission} from "../../../src/watch-lifecycle/owned-moment-pre-key";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {frameLifecycleProof} from "../../../src/watch-lifecycle/proof";
import {WatchRestoreAuthority,type WatchPreferenceState} from "../../../src/watch-lifecycle/restore-authority";
import {readWatchPreferenceState} from "../../../src/watch-lifecycle/registry-scope";
import {createWatchPreferenceAcceptanceOwner,readWatchPreferenceAcceptance} from "../../../src/watch-lifecycle/preference-acceptance";
import {runWatchRestoreTransition} from "../../../src/watch-lifecycle/restore-transition";
import {applyWatchPreference} from "../../../src/watch-lifecycle/preference";

const domain={name:"ECDSA",namedCurve:"P-256"},algorithm={name:"ECDSA",hash:"SHA-256"};
const hex=(input:ArrayBuffer)=>Array.from(new Uint8Array(input),b=>b.toString(16).padStart(2,"0")).join("");
const encoder=new TextEncoder();
const nowSeconds=()=>Math.floor(Date.now()/1000);
const fixtureKey=()=>crypto.subtle.generateKey(domain,true,["sign","verify"]);
const keyFingerprint=async(key:CryptoKey)=>hex(await crypto.subtle.digest("SHA-256",await crypto.subtle.exportKey("spki",key)));
const role="watch_moment_alert" as const;

it("retains only exact signed-owner acceptance, rejects rollback and recovers a lost D1 commit without backfill",async()=>{
 const ns=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const scope={installation:"pre-key-acceptance-fixture",receiver:"physical-watch",incarnation:"pair-v1",epoch:1,key_fingerprint:"a".repeat(64)};
 const stub=ns.get(ns.idFromName((await watchRestoreActorName(scope))!));
 await runInDurableObject(stub,async(_instance,ctx)=>{
  const authority=new WatchRestoreAuthority(ctx.storage),accept=createWatchPreferenceAcceptanceOwner(ctx.storage);
  expect(authority.initializeDisabled(scope)).toBe(true);
  const baseline={revision:0,operation:null,body_hash:null,enabled:0,sealed:0};
  const choice=(revision:number,enabled=1):WatchPreferenceState=>({revision,enabled,sealed:0,operation:`choice-${revision}`,body_hash:String(revision).repeat(64)});
  let observed=baseline as WatchPreferenceState,time=1_000,lost=true;
  const submit=vi.fn(async()=>{observed=choice(observed.revision+1);if(lost)throw new Error("fixture lost D1 reply");});
  const ports={async readback(){return observed;},submit,assertCurrent(){},
   confirmAcceptance: ((s,v)=>accept(s,v,()=>time)) as typeof accept};
  expect(await runWatchRestoreTransition(authority,scope,0,choice(1),ports)).toBe("unknown");
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,observed)).toBeNull();
  // The pending choice can recover only by exact equality and a trusted clock at confirmation.
  expect(await runWatchRestoreTransition(authority,scope,0,{...choice(1),operation:"other-choice"},ports)).toBe("unavailable");
  time=1_100;lost=false;
  expect(await runWatchRestoreTransition(authority,scope,0,choice(1),ports)).toBe("confirmed");
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,observed)).toEqual({version:1,accepted_at_ms:1100});
  time=1_300;
  expect(await runWatchRestoreTransition(authority,scope,0,choice(1),ports)).toBe("confirmed");
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,observed)).toEqual({version:1,accepted_at_ms:1100});
  expect(submit).toHaveBeenCalledOnce();
  // Force a write failure after the restore CAS; the stable transaction must roll it back.
  ctx.storage.sql.exec("CREATE TRIGGER reject_acceptance BEFORE UPDATE ON watch_restore_acceptance_v1 BEGIN SELECT RAISE(ABORT,'fixture conflict'); END");
  const next=choice(2,0),offPorts={...ports,async submit(){observed=next;}};
  expect(await runWatchRestoreTransition(authority,scope,1,next,offPorts)).toBe("unknown");
  expect(authority.classifyObservation(scope,next)).toBe("pending");
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,choice(1))).toBeNull();
  ctx.storage.sql.exec("DROP TRIGGER reject_acceptance");
  time=1_099;
  expect(await runWatchRestoreTransition(authority,scope,1,next,offPorts)).toBe("unknown");
  expect(authority.classifyObservation(scope,next)).toBe("pending");
  time=1_400;
  expect(await runWatchRestoreTransition(authority,scope,1,next,offPorts)).toBe("confirmed");
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,next)).toBeNull();
  const third=choice(3);
  expect(await authority.begin(scope,next,third)).toBe(true);
  expect(authority.confirm(scope,third)).toBe(true); // historical unqualified transition
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,third)).toBeNull();
  expect(accept(scope,third,()=>9_999)).toBe(false); // not backfilled
  expect(authority.advanceGeneration(scope,{...scope,incarnation:"pair-v2",epoch:2})).toBe(true);
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,choice(1))).toBeNull();
 });
});

it("issues only an exact signed, read-only Watch pre-key proof after stable trusted opt-in and double readback",async()=>{
 const [core,machine,issuer,outsider]=await Promise.all([fixtureKey(),fixtureKey(),fixtureKey(),fixtureKey()]);
 const spki=await crypto.subtle.exportKey("spki",core.publicKey),key_fingerprint=await keyFingerprint(core.publicKey);
 const scope={installation:"pre-key-signer-fixture",receiver:"physical-watch",incarnation:"pair-v1",epoch:1,key_fingerprint};
 const ns=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const stub=ns.get(ns.idFromName((await watchRestoreActorName(scope))!));
 await runInDurableObject(stub,async(_instance,ctx)=>{
  const db=env.DB;
  const create=(sql:string)=>db.prepare(sql.replace(/CREATE (TABLE|TRIGGER|INDEX) (?!IF NOT EXISTS)/g,"CREATE $1 IF NOT EXISTS ")).run();
  for(const sql of schema.trim().split(/;\s*(?=CREATE)/))await create(sql);
  for(const sql of installSchema.split(";").map(v=>v.trim()).filter(Boolean))await create(sql);
  await db.prepare(`CREATE TABLE IF NOT EXISTS registrations(id TEXT PRIMARY KEY,apns_token_hash TEXT,ha_install_id TEXT,ha_user_hash TEXT,
   device_id TEXT,topic TEXT,apns_environment TEXT,disabled INTEGER,invalid INTEGER,client_type TEXT,app_bundle_id TEXT)`).run();
  const credential=await issueInstallToken(db,{ha_install_id:scope.installation});
  const restore=new WatchRestoreAuthority(ctx.storage);
  expect(restore.initializeDisabled(scope)).toBe(true);
  await db.prepare("INSERT INTO watch_lifecycle_issuer VALUES (?,1,?,'watch-lifecycle',1,?)").bind(scope.installation,scope.key_fingerprint,hex(spki)).run();
  await db.prepare("INSERT INTO watch_lifecycle_preference(installation,receiver,epoch,incarnation) VALUES (?,?,1,?)")
   .bind(scope.installation,scope.receiver,scope.incarnation).run();
  const deviceId="djconnect-watchos-ABCDEF123456",haUserHash="b".repeat(64),apnsTokenSha256="c".repeat(64),registrationId="watch-registration";
  const topic="dev.djconnect.ios.watch",release={platform:"watchos",team_id:"ZEML4LPXH4",bundle_id:topic,distribution:"development",
   signed_build:"90111",apns_environment:"sandbox",protected_release_receipt_sha256:"d".repeat(64)} as const;
  await db.prepare("INSERT INTO registrations VALUES(?,?,?,?,?,?,'sandbox',0,0,'watchos',?)")
   .bind(registrationId,apnsTokenSha256,scope.installation,haUserHash,deviceId,topic,topic).run();
  const audience="fixture-watch-choices",writer=createOwnedWatchPreference({db,audience,actor:ctx,namespace:ns,assertPairingCurrent(){},assertMachineCurrent(){}});
  const write=async(enabled:boolean,expected_version:number,qualified:boolean)=>{
   const expiry=nowSeconds()+20,at=expiry-20,action="preference-write" as const;
   const body=encoder.encode(canonical({...scope,operation:`signed-${expected_version+1}`,enabled,expected_version,audience,action,expiry}));
   const sig=await crypto.subtle.sign(algorithm,core.privateKey,await frameLifecycleProof(body,audience,at));
   if(!qualified)return applyWatchPreference(db,body,new Uint8Array(sig),new Uint8Array(spki),audience,at,()=>{},restore);
   return (await writer({installation:scope.installation,action,credentialId:"fixture-core-machine",credentialGeneration:1,expiresAt:expiry,submitBeforeMs:Date.now()+1000},
    scope,body,new Uint8Array(sig))).json();
  };
  const signal=new AbortController().signal,expiresAtMs=Date.now()+60_000;
  const nonce=base64Url(Uint8Array.from({length:32},(_,i)=>i).buffer);
  const pair={pair_binding:"e".repeat(64),pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"f".repeat(32)};
  const requestFrame=(provided:string)=>encoder.encode(canonical(["synthetic-private-core-authority",watchMomentPreKeyAudience,role,provided]));
  const token=await crypto.subtle.sign(algorithm,machine.privateKey,requestFrame(nonce));
  let active=true,mode:"valid"|"bad-key"|"rotation-during-sign"|"off-during-sign"|"wrong-nonce"|"clock-back"="valid",clockOffset=0;
  const pin={installation:scope.installation,generation:"prekey-issuer-fixture-v1",publicKeySpki:new Uint8Array(await crypto.subtle.exportKey("spki",issuer.publicKey)),
   publicKeySha256:await keyFingerprint(issuer.publicKey),expiresAtMs};
  const resolve=vi.fn(async(source:unknown,intent:{nonce:string;role:typeof role;audience:typeof watchMomentPreKeyAudience})=>{
   if(!(source instanceof ArrayBuffer)||!await crypto.subtle.verify(algorithm,machine.publicKey,source,requestFrame(intent.nonce)))return null;
   return {...intent,...(mode==="wrong-nonce"?{nonce:"a".repeat(43)}:{}),scope,corePair:pair,credentialId:credential.id,haUserHash,deviceId,
    registrationId,apnsTokenSha256,release,expiresAtMs,assertCurrent(){if(!active)throw new Error("unavailable");}} satisfies ProtectedWatchMomentPreKeyAdmission;
  });
  const sign=vi.fn(async(frame:Uint8Array<ArrayBuffer>)=>{
   if(mode==="rotation-during-sign")await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind("2".repeat(64),registrationId).run();
   if(mode==="off-during-sign")expect(await write(false,3,true)).toMatchObject({revision:4,enabled:0});
   if(mode==="clock-back")clockOffset=-50;
   return new Uint8Array(await crypto.subtle.sign(algorithm,mode==="bad-key"?outsider.privateKey:issuer.privateKey,frame));
  });
  const options={db,actor:ctx,namespace:ns,now:()=>Date.now()+clockOffset,pin,resolve,sign};
  const choose=()=>createProtectedWatchMomentPreKeySigner(options);
  expect(await createProtectedWatchMomentPreKeySigner()(token,nonce,signal)).toBeNull();
  expect(await choose()(token,nonce,signal)).toBeNull(); // default OFF, no acceptance
  expect(await write(true,0,false)).toMatchObject({revision:1,enabled:1});
  expect(await choose()(token,nonce,signal)).toBeNull(); // old ON cannot be backfilled into proof
  expect(await write(false,1,true)).toMatchObject({revision:2,enabled:0});
  await new Promise(resolve=>setTimeout(resolve,2));
  expect(await write(true,2,true)).toMatchObject({revision:3,enabled:1});
  const state=(await readWatchPreferenceState(db,scope))!;
  const acceptance=readWatchPreferenceAcceptance(ctx.storage,scope,state);
  expect(acceptance).not.toBeNull();
  expect(sign).not.toHaveBeenCalled();
  expect(await choose()(new ArrayBuffer(64),nonce,signal)).toBeNull();
  expect(await choose()(token,"a".repeat(43),signal)).toBeNull();
  expect(await choose()(token,base64Url(new Uint8Array(32).buffer),signal)).toBeNull();
  mode="wrong-nonce";expect(await choose()(token,nonce,signal)).toBeNull();
  mode="bad-key";expect(await choose()(token,nonce,signal)).toBeNull();
  mode="clock-back";expect(await choose()(token,nonce,signal)).toBeNull();clockOffset=0;
  mode="valid"; active=false; expect(await choose()(token,nonce,signal)).toBeNull(); active=true;
  expect(await createProtectedWatchMomentPreKeySigner({...options,pin:{...pin,publicKeySha256:key_fingerprint}})(token,nonce,signal)).toBeNull();
  const signed=await choose()(token,nonce,signal);
  const consent_generation=await sha256Hex(canonical([state.revision,state.operation,state.body_hash]));
  const core_binding_sha256=await sha256Hex(canonical(["DJC-WATCH-MOMENTS-PREKEY-PAIR-BINDING-V1",
   [deviceId,scope.installation,pair.pair_binding,pair.pair_generation,pair.profile_binding],registrationId,"sandbox",apnsTokenSha256,state.revision,state.operation,state.body_hash]));
  expect(signed?.payload).toMatchObject({...scope,scope:role,audience:watchMomentPreKeyAudience,state:"pre_key_scope",nonce,
   registration_id:registrationId,device_id:deviceId,consent_generation,core_binding_sha256,issuer_generation:pin.generation,watch_build:"90111"});
  expect(Object.keys(signed!.payload)).toHaveLength(23);
  expect(signed!.payload.expires_at_ms-signed!.payload.issued_at_ms).toBeLessThanOrEqual(30_000);
  const signature=Uint8Array.from(atob(signed!.signature_b64url.replaceAll("-","+").replaceAll("_","/")),c=>c.charCodeAt(0));
  expect(await crypto.subtle.verify(algorithm,issuer.publicKey,signature,watchMomentPreKeyScopeSigningBytes(signed!.payload))).toBe(true);
  expect(await crypto.subtle.verify(algorithm,issuer.publicKey,signature,watchMomentPreKeyScopeSigningBytes({...signed!.payload,device_id:"another"}))).toBe(false);
  expect(JSON.stringify(signed)).not.toContain(credential.token);
  expect(ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE name='watch_moment_native_receipt_v1' OR name='watch_moment_alert_challenge_v1'").toArray()).toHaveLength(0);
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,state)).toEqual(acceptance);
  mode="rotation-during-sign";expect(await choose()(token,nonce,signal)).toBeNull();
  await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind(apnsTokenSha256,registrationId).run();
  mode="off-during-sign";expect(await choose()(token,nonce,signal)).toBeNull();
  expect(readWatchPreferenceAcceptance(ctx.storage,scope,state)).toBeNull();
 });
});

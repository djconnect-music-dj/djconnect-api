import ownerMapping from "../../../migrations/0042_shared_watch_moment_owners.sql?raw";
import {createD1WatchMomentAuthority,sharedWatchMachineSigningBytes,sharedWatchOwnerRequestDigest,sharedWatchOwnerSnapshotSigningBytes} from "../../../src/watch-lifecycle/shared-watch-moment-runtime";
import {createSharedWatchPublication} from "../../../src/watch-lifecycle/protected-shared-watch-publication";
import {watchDispatchScopeBinding} from "../../../src/watch-lifecycle/dispatch-identity";
import {createSharedWatchRegistrationTransition, captureSharedWatchRegistrationNegativeFence, readProtectedWatchInvalidation, watchRegistrationTransitionSigningBytes} from "../../../src/watch-lifecycle/shared-watch-registration-transition";
import {env,runInDurableObject} from "cloudflare:test";
import {expect,it,vi} from "vitest";
import * as apple from "../../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import schema from "../../../src/watch-lifecycle/preference-schema.sql?raw";
import momentSchema from "../../../src/watch-moment/schema.sql?raw";
import markerSchema from "../../../migrations/0039_protected_watch_registration_writes.sql?raw";
import ordinaryRevocations from "../../../migrations/0024_ordinary_push_revocations.sql?raw";
import { markRegistrationError, unregister, upsertRegistration } from "../../../src/repositories/registrations";
import installSchema from "../../../migrations/0002_install_tokens.sql?raw";
import {issueInstallToken} from "../../../src/repositories/installTokens";
import {base64Url,encryptSecret,sha256Hex} from "../../../src/crypto";
import {canonical} from "../../../src/watch-moment/wire";
import {momentProducerTranscript} from "../../../src/watch-moment/producer-proof";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {WatchRestoreAuthority} from "../../../src/watch-lifecycle/restore-authority";
import {createWatchPreferenceAcceptanceOwner,readWatchPreferenceAcceptance} from "../../../src/watch-lifecycle/preference-acceptance";
import {readWatchPreferenceState} from "../../../src/watch-lifecycle/registry-scope";
import {applyWatchPreference} from "../../../src/watch-lifecycle/preference";
import {frameLifecycleProof} from "../../../src/watch-lifecycle/proof";
import {createLegacyWatchMomentChannelForQualification,createOwnedWatchMomentChannel,watchMomentPublicationAudience} from "../../../src/watch-lifecycle/owned-moment-channel";
import {watchMomentFirstKeySigningBytes,watchMomentRecipientGrantSigningBytes,
 type WatchMomentNativeChallenge,type ProtectedWatchMomentRelease} from "../../../src/watch-lifecycle/moment-recipient-admission";
import {createWatchMomentNativeReceiptOwner,createWatchMomentProtectedReceiptReader,readDurableWatchMomentRecipient,
 type WatchMomentNativeReceiptOwnerOptions,type WatchMomentProtectedReceiptReader}
 from "../../../src/watch-lifecycle/moment-native-receipt-owner";
import {createProtectedWatchMomentFirstKeyOwner,watchMomentFirstKeyIntentSha256,
 type ProtectedWatchMomentFirstKeyAdmission,type WatchMomentFirstKeyAction} from "../../../src/watch-lifecycle/owned-moment-first-key";
import privateActorDefault,{createProtectedWatchMomentActorDispatcher,protectedWatchMomentActorRequestSha256,
 protectedWatchMomentDispatchAudience,type ProtectedWatchMomentAction,type ProtectedWatchMomentActorAdmission}
 from "../../../src/watch-lifecycle/protected-moment-dispatcher";
import {openSharedWatchAdmissionJournal,sharedWatchLeaseSigningBytes,type WatchEnrollmentLeaseIdentity} from "../../../src/watch-lifecycle/shared-watch-admission-journal";
import {createSharedWatchLeaseIssuer} from "../../../src/watch-lifecycle/shared-watch-lease-issuer";
import {createWatchRetirement} from "../../../src/watch-lifecycle/retirement";
import {WatchDispatchFence} from "../../../src/watch-lifecycle/dispatch-fence";
import sharedDefault,{forwardSharedWatchEnrollment,runSharedWatchEnrollment,
 type SharedWatchEnrollmentAuthority} from "../../../src/watch-lifecycle/protected-shared-watch-enrollment";
import {watchMomentPreKeyScopeSigningBytes} from "../../../src/watch-lifecycle/owned-moment-pre-key";
import type {AppEnv} from "../../../src/types";

const cryptoAlgorithm={name:"ECDSA",namedCurve:"P-256"};
const signatureAlgorithm={name:"ECDSA",hash:"SHA-256"};
const toHex=(bytes:ArrayBuffer)=>Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,"0")).join("");
const encode=(value:unknown)=>Uint8Array.from(new TextEncoder().encode(canonical(value)));
const grantSign=(key:CryptoKey,value:unknown)=>crypto.subtle.sign(signatureAlgorithm,key,watchMomentRecipientGrantSigningBytes(value));

it.each(["normal-restart","token-rotation-race","issuer-withdrawal","re-pair","explicit-token-rotation","expired","protected-core-port","protected-missing-acceptance","protected-signer-rotation-race","protected-apple-off-race","private-actor-dispatcher","shared-runtime-a","shared-runtime-b","shared-preference-off","shared-preference-fence-missing","signed-token-delete","signed-token-rotate","signed-token-aba"] as const)("durable Watch proof and exact same-owner dispatch: %s",async scenario=>{
 const sharedRuntime=scenario.startsWith("shared-runtime-");
 const realm=scenario==="shared-runtime-b"?"production":"sandbox";
 const [core,operator,provider]=await Promise.all([0,1,2].map(()=>crypto.subtle.generateKey(cryptoAlgorithm,true,["sign","verify"])));
 const spki=await crypto.subtle.exportKey("spki",core.publicKey),key_fingerprint=toHex(await crypto.subtle.digest("SHA-256",spki));
 const scope={installation:"native-watch-lab-"+scenario,receiver:"physical-watch-fixture",incarnation:"pair-v1",epoch:1,key_fingerprint};
 const ns=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const stub=ns.get(ns.idFromName((await watchRestoreActorName(scope))!));
 await runInDurableObject(stub,async(_instance,ctx)=>{
  const db=env.DB;
  const create=(sql:string)=>db.prepare(sql.replace(/CREATE (TABLE|TRIGGER|INDEX) (?!IF NOT EXISTS)/g,"CREATE $1 IF NOT EXISTS ")).run();
  for(const sql of schema.trim().split(/;\s*(?=CREATE)/))await create(sql);
  for(const sql of (momentSchema+"\n"+installSchema).split(";").map(v=>v.trim()).filter(Boolean))await create(sql);
  const credential=await issueInstallToken(db,{ha_install_id:scope.installation});
  await db.prepare(`CREATE TABLE IF NOT EXISTS registrations(id TEXT PRIMARY KEY,apns_token_hash TEXT,ha_install_id TEXT,ha_user_hash TEXT,
   device_id TEXT,topic TEXT,apns_environment TEXT,disabled INTEGER,invalid INTEGER,last_error_code TEXT,client_type TEXT,
   app_bundle_id TEXT,categories_json TEXT,apns_token_ciphertext TEXT,apns_token_nonce TEXT,apns_token_key_version TEXT,apns_token TEXT,updated_at TEXT,last_success_at TEXT,
   moment_opt_in_id TEXT,moment_opt_in_at_ms INTEGER,moment_owner_hash TEXT, app_version TEXT,locale TEXT,
   created_at TEXT,registration_receipt_version INTEGER DEFAULT 0,
   UNIQUE(ha_install_id,device_id,client_type,apns_token_hash))`).run();
  const signal=new AbortController().signal,owner=new WatchRestoreAuthority(ctx.storage);
  expect(owner.initializeDisabled(scope)).toBe(true);
  await db.prepare("INSERT INTO watch_lifecycle_issuer VALUES (?,1,?,'watch-lifecycle',1,?)").bind(scope.installation,scope.key_fingerprint,toHex(spki)).run();
  await db.prepare("INSERT INTO watch_lifecycle_preference(installation,receiver,epoch,incarnation) VALUES (?,?,1,?)")
   .bind(scope.installation,scope.receiver,scope.incarnation).run();
  const qualified=sharedRuntime||scenario==="private-actor-dispatcher"||scenario.startsWith("protected-")&&scenario!=="protected-missing-acceptance";
  const preference=(operation:string,enabled:boolean,version:number)=>encode({...scope,operation,enabled,expected_version:version,
   audience:"fixture-watch-preferences",action:"preference-write",expiry:Math.floor(Date.now()/1000)+25});
  const fenced=scenario.startsWith("shared-preference-");
  const journal=fenced?(await openSharedWatchAdmissionJournal(ctx,ns,scope))!:undefined;
  const apply=async(data:Uint8Array<ArrayBuffer>)=>{
   const time=Math.floor(Date.now()/1000);
   const signature=await crypto.subtle.sign(signatureAlgorithm,core.privateKey,await frameLifecycleProof(data,"fixture-watch-preferences",time));
   return applyWatchPreference(db,data,new Uint8Array(signature),new Uint8Array(spki),"fixture-watch-preferences",time,()=>{},owner,
    qualified||fenced?createWatchPreferenceAcceptanceOwner(ctx.storage):undefined,journal&&((next,current)=>{
      if(scenario==="shared-preference-fence-missing")return Promise.resolve(false);
      return journal.blockPreferenceOff(data,new Uint8Array(signature),new Uint8Array(spki),"fixture-watch-preferences",next,current);
    }), journal?.hasPreferenceOff);
  };
  const chosen=preference("user-enabled-watch-moments",true,0);
  expect(await apply(chosen)).toMatchObject({operation:"user-enabled-watch-moments",revision:1,enabled:1});
  const now=Date.now(),scopeHash=(realm==="production"?"d":"a").repeat(64),locale="nl-NL",
    ha_user_hash=(realm==="production"?"c":"b").repeat(64),device_id=realm==="production"?"djconnect-watchos-BCDEFA654321":"djconnect-watchos-ABCDEF123456";
  const consent_body_sha256=await sha256Hex(new TextDecoder().decode(chosen)),consent_generation=await sha256Hex(canonical([1,"user-enabled-watch-moments",consent_body_sha256]));
  if(journal){
    const id:WatchEnrollmentLeaseIdentity={scope,credentialId:credential.id,machineGeneration:1,deviceId:device_id,realm:"sandbox",
      releaseReceiptSha256:scopeHash,corePair:{pair_binding:scopeHash,pair_generation:"01234567-89ab-4cde-8f01-234567890123",
        profile_binding:"c".repeat(32)},selection:{consent_generation,registration_id:"old-registration",apns_token_sha256:scopeHash}};
    let at=now;
    const lease=async(identity:WatchEnrollmentLeaseIdentity,revision:number,preference?:{revision:number;operation:string;body_hash:string;enabled:number;sealed:number})=>{
      const c={version:1,action:revision===1?"install":"renew",identity,revision,issuedAtMs:++at,expiresAtMs:at+10_000};
      const sign=new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,operator.privateKey,sharedWatchLeaseSigningBytes(c)));
      return journal.apply(canonical(c),sign,operator.publicKey,()=>{},()=>at,preference);
    };
    expect(await lease(id,1)).toBe(true);
    const guard=journal.guard(id,()=>at)!;
    const off=preference("disable-existing-on",false,1);
    const signedOff=async(bytes:Uint8Array<ArrayBuffer>)=>new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,
      await frameLifecycleProof(bytes,"fixture-watch-preferences",Math.floor(Date.now()/1000))));
    const offState={revision:2,operation:"disable-existing-on",body_hash:await sha256Hex(new TextDecoder().decode(off)),enabled:0,sealed:0};
    const spkiBytes=new Uint8Array(spki);
    expect(await journal.blockPreferenceOff(off,await signedOff(off),spkiBytes,"fixture-watch-preferences",offState,()=>{})).toBe(false); // not reserved
    expect(()=>guard()).not.toThrow();
    if(scenario==="shared-preference-fence-missing"){
      await expect(apply(off)).rejects.toThrow("Watch preference restore outcome unknown");
      expect(await db.prepare("SELECT enabled,revision FROM watch_lifecycle_preference WHERE installation=?").bind(scope.installation).first())
        .toEqual({enabled:1,revision:1});
      expect(()=>guard()).toThrow();
      expect(journal.guard(id,()=>at)).toBeNull();
      return;
    }
    await new Promise(resolve=>setTimeout(resolve,2));
    expect(await apply(off)).toMatchObject({revision:2,enabled:0});
    expect(()=>guard()).toThrow();
    expect(journal.guard(id,()=>at)).toBeNull();
    expect(await journal.blockPreferenceOff(off,await signedOff(off),spkiBytes,"fixture-watch-preferences",offState,()=>{})).toBe(false); // replay
    const newer=preference("enable-after-signed-off",true,2);
    const next={revision:3,operation:"enable-after-signed-off",body_hash:await sha256Hex(new TextDecoder().decode(newer)),enabled:1,sealed:0};
    const nextId={...id,selection:{...id.selection,consent_generation:await sha256Hex(canonical([next.revision,next.operation,next.body_hash]))}};
    expect(await lease(nextId,2,next)).toBe(false); // unsigned/unaccepted ON is no authority
    await new Promise(resolve=>setTimeout(resolve,2));
    expect(await apply(newer)).toMatchObject({revision:3,enabled:1});
    expect(await lease(nextId,2,next)).toBe(true);
    expect(()=>journal.guard(nextId,()=>at)!()).not.toThrow();
    expect(()=>guard()).toThrow();
    expect(journal.guard(id,()=>at)).toBeNull();
    return;
  }
  const apns_token_sha256=await sha256Hex("e".repeat(64)),cipherKey=btoa("0123456789abcdef0123456789abcdef"),registration_id="actual-watch-registration-"+scenario;
  const cipher=await encryptSecret("e".repeat(64),cipherKey),topic="dev.djconnect.ios.watch";
  await db.prepare(`INSERT INTO registrations(id,apns_token_hash,ha_install_id,ha_user_hash,device_id,topic,apns_environment,disabled,invalid,last_error_code,client_type,
     app_bundle_id,categories_json,apns_token_ciphertext,apns_token_nonce,apns_token_key_version,apns_token,updated_at,last_success_at)
     VALUES(?,?,?,?,?,?,?,0,0,NULL,'watchos',?,'["ask_dj"]',?,?,?,NULL,NULL,NULL)`)
   .bind(registration_id,apns_token_sha256,scope.installation,ha_user_hash,device_id,topic,realm,topic,cipher.ciphertext,cipher.nonce,cipher.keyVersion).run();
  const key_id_b64=btoa("Q".repeat(32));
  const key_hash=await sha256Hex(key_id_b64);
  const release:ProtectedWatchMomentRelease={platform:"watchos",team_id:"ZEML4LPXH4",bundle_id:topic,distribution:realm==="production"?"testflight":"development",
   signed_build:realm==="production"?"91837":"90111",apns_environment:realm,protected_release_receipt_sha256:scopeHash};
  let appleMode:"good"|"rejected"|"wrong-build"|"expired-status"="good";
  const trace:string[]=[];
  let appleGate:(()=>Promise<void>)|undefined;
  const fake=vi.spyOn(apple,"verifyAppleAttestationEvidence").mockImplementation(async()=>{
   trace.push("apple_verified_boundary");
   if(appleGate)await appleGate();
   if(appleMode==="rejected")return null;
   if(scenario==="token-rotation-race")await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind("2".repeat(64),registration_id).run();
   if(scenario==="protected-apple-off-race")expect(await apply(preference("user-disabled-during-apple",false,1))).toMatchObject({revision:2,enabled:0});
   return {
   scope:"APPLE_ATTESTATION_AND_RECEIPT_CRYPTO_STATUS_ONLY_NO_ENROLLMENT",launch_validation_category_b64:realm==="production"?"AgAAAA==":"AwAAAA==",bundle_version:appleMode==="wrong-build"?"99999":release.signed_build,
   public_key_spki_b64:"AA==",receipt:Uint8Array.of(0),expires:now+60_000,receiptCreated:now,
   attestationPathScope:"APPLE_APPATTEST_PROTOCOL_PATH_VALIDITY_ONLY_NO_REVOCATION_ASSERTION",
   receiptScope:"APPLE_RECEIPT_SIGNATURE_PATH_FIELDS_AND_FRESH_SIGNED_COMMON_STATUS_ONLY_NO_ENROLLMENT",
   receiptCertificates:{issuer_b64:"AA==",signer_b64:"AA=="},statusCheckedAt:now,statusExpiresAt:appleMode==="expired-status"?now-1:now+45_000,
   };
  });
  const grantFor=vi.fn(async(original:Readonly<WatchMomentNativeChallenge>,apple_key_sha256:string)=>{
   const payload={version:1,scope:"watch_moment_alert",first_key_transcript_sha256:await sha256Hex(new TextDecoder().decode(watchMomentFirstKeySigningBytes(original))),
    apple_key_sha256,consent_revision:1,consent_operation:"user-enabled-watch-moments",consent_body_sha256,
    consent_committed_at_ms:now,expires_at_ms:now+60_000};
   return {payload,signature_b64url:base64Url(await grantSign(operator.privateKey,payload))};
  });
  try {
   let clockOffset=0;
   const selected:WatchMomentNativeReceiptOwnerOptions={db,actor:ctx,namespace:ns,scope,credentialId:credential.id,haUserHash:ha_user_hash,deviceId:device_id,
    trust:{release,grantIssuer:operator.publicKey,assertCurrent(){}},resolveSignedGrant:grantFor,now:()=>Date.now()+clockOffset};
   const originalOwner=createWatchMomentNativeReceiptOwner(selected);
   expect(await createWatchMomentNativeReceiptOwner().challenge(signal)).toBeNull();
   if(scenario==="private-actor-dispatcher"||sharedRuntime){
    const [machine,preKey]=await Promise.all([0,1].map(()=>crypto.subtle.generateKey(cryptoAlgorithm,true,["sign","verify"])));
    const [preSpki,postSpki]=await Promise.all([preKey.publicKey,operator.publicKey].map(key=>crypto.subtle.exportKey("spki",key)));
    const [preFingerprint,postFingerprint]=await Promise.all([preSpki,postSpki].map(async raw=>toHex(await crypto.subtle.digest("SHA-256",raw))));
    const signerPkcs8=new Uint8Array(await crypto.subtle.exportKey("pkcs8",provider.privateKey));
    const pem="-----BEGIN PRIVATE KEY-----\n"+btoa(String.fromCharCode(...signerPkcs8))+"\n-----END PRIVATE KEY-----";
    const appEnv={DB:db,APNS_ENVIRONMENT:realm,APNS_TEAM_ID:sharedRuntime?"FIXTURE123":"fixture-team",APNS_KEY_ID:"fixture-key",APNS_TOKEN_ENCRYPTION_KEY:cipherKey,
     ...(sharedRuntime?{APNS_SANDBOX_KEY_ID:"SANDBOX123",APNS_SANDBOX_PRIVATE_KEY:pem,
      APNS_PRODUCTION_KEY_ID:"RELEASE123",APNS_PRODUCTION_PRIVATE_KEY:pem}:{APNS_PRIVATE_KEY:pem})} as AppEnv;
    const providerFetch=vi.fn(async(_input:RequestInfo|URL,_init?:RequestInit)=>new Response("{}",{status:200}));
    const role="watch_moment_alert" as const,installation=scope.installation,expiresAtMs=now+60_000;
    const corePair={pair_binding:"7".repeat(64),pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"8".repeat(32)};
    const selection={consent_generation,registration_id,apns_token_sha256,apns_environment:realm,protected_release_receipt_sha256:scopeHash};
    const preSign=vi.fn(async(frame:Uint8Array<ArrayBuffer>)=>new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,preKey.privateKey,frame)));
    const postSign=vi.fn(async(frame:Uint8Array<ArrayBuffer>)=>{
     trace.push("post_key_signer");
     expect(new TextDecoder().decode(frame)).not.toContain(key_id_b64);
     return new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,operator.privateKey,frame));
    });
    const pre={pin:{installation,generation:"dedicated-pre-key",publicKeySpki:new Uint8Array(preSpki),publicKeySha256:preFingerprint,expiresAtMs},sign:preSign};
    const post={installation,publicKeySha256:postFingerprint,publicKeySpki:new Uint8Array(postSpki),expiresAtMs,sign:postSign,assertCurrent(){}};
    type FixtureToken={nonce:string;signature:ArrayBuffer;cutoff:number};
    const frame=(action:ProtectedWatchMomentAction,digest:string,nonce:string,cutoff:number)=>encode([
     "synthetic-private-actor-admission-v1",protectedWatchMomentDispatchAudience,role,installation,scope.receiver,corePair.profile_binding,action,digest,nonce,cutoff,
    ]);
    const issue=async(action:ProtectedWatchMomentAction,body:unknown)=>{
     const nonce=crypto.randomUUID(),cutoff=Date.now()+10_000;
     return {nonce,cutoff,signature:await crypto.subtle.sign(signatureAlgorithm,machine.privateKey,
      frame(action,await protectedWatchMomentActorRequestSha256(action,body),nonce,cutoff))};
    };
    let mode:"matching"|"stale-consent"|"wrong-owner"|"expired"|"wrong-release"|"wrong-digest"|"rotation-denied"|"release-denied"="matching";
    const authenticate=vi.fn(async(candidate:unknown,intent:{action:ProtectedWatchMomentAction;requestSha256:string})=>{
     if(!candidate||typeof candidate!=="object")return null;
     const token=candidate as FixtureToken;
     if(!(token.signature instanceof ArrayBuffer)||!await crypto.subtle.verify(signatureAlgorithm,machine.publicKey,
      token.signature,frame(intent.action,intent.requestSha256,token.nonce,token.cutoff)))return null;
     return {...intent,role,audience:protectedWatchMomentDispatchAudience,requestSha256:mode==="wrong-digest"?"0".repeat(64):intent.requestSha256,
      scope:mode==="wrong-owner"?{...scope,receiver:"different-watch"}:scope,corePair,credentialId:credential.id,haUserHash:ha_user_hash,deviceId:device_id,
      selection:{...selection,...(mode==="stale-consent"?{consent_generation:"2".repeat(64)}:{}),
       ...(mode==="wrong-release"?{protected_release_receipt_sha256:"3".repeat(64)}:{})},
      submitBeforeMs:mode==="expired"?Date.now()-1:token.cutoff,assertCurrent(){}} satisfies ProtectedWatchMomentActorAdmission;
    });
    const options={installation,actor:ctx,namespace:ns,env:appEnv,release,now:Date.now,providerFetch,preKey:pre,postKeyIssuer:post,
     authenticate,assertRotationCurrent(){if(mode==="rotation-denied")throw new Error("owner epoch withdrawn");},
     assertReleaseCurrent(){if(mode==="release-denied")throw new Error("catalog no longer admitted");}};
    const actor=createProtectedWatchMomentActorDispatcher(options);
    // Place real admission/DO serving adapters around the direct dispatcher.
    // These local authorities and keys are fixtures only.
    const wireProof=async(path:ProtectedWatchMomentAction,body:unknown)=>{
     const cap=await issue(path,body);
     return base64Url(encode({...cap,signature:base64Url(cap.signature)}).buffer);
    };
    const unwrap=(proof:string)=>{
     const decode=(v:string)=>Uint8Array.from(atob(v.replaceAll("-","+").replaceAll("_","/")),x=>x.charCodeAt(0));
     const decoded=JSON.parse(new TextDecoder().decode(decode(proof)));
     return {...decoded,signature:decode(decoded.signature).buffer};
    };
    const authority=async(proof:string,intent:Parameters<typeof authenticate>[1])=>authenticate(unwrap(proof),intent);
    const watchNamespace={idFromName:(name:string)=>ns.idFromName(name),get:(id:DurableObjectId)=>{
     expect(id.equals(ctx.id)).toBe(true);
     return {watchEnrollment:(proof:string,action:string,raw:string)=>runSharedWatchEnrollment(serving,{DB:db},ctx,proof,action,raw)};
    }} as SharedWatchEnrollmentAuthority["namespace"];
    const serving:SharedWatchEnrollmentAuthority={namespace:watchNamespace,
     verifyOutbound:vi.fn(async(proof,bound)=>{
      const admitted=await authority(proof,bound);
      return admitted && {...bound,installation:admitted.scope.installation,credentialId:admitted.credentialId,
       machineGeneration:1,submitBeforeMs:admitted.submitBeforeMs,assertCurrent:admitted.assertCurrent};
     }),
     selectCurrent:vi.fn(async(verified,bound)=>{
      const admitted={...bound,scope,corePair,credentialId:credential.id,haUserHash:ha_user_hash,deviceId:device_id,
       selection,submitBeforeMs:verified.submitBeforeMs,assertCurrent:verified.assertCurrent};
      return {pinned:{scope,deviceId:device_id,credentialId:credential.id,machineGeneration:1,realm:"sandbox",
       releaseReceiptSha256:scopeHash},admission:admitted};
     }),actorConfig:()=>options};
    const ledger=await openSharedWatchAdmissionJournal(ctx,ns,scope);
    const leaseKey=await crypto.subtle.generateKey(cryptoAlgorithm,true,["sign","verify"]);
    const leaseFingerprint=toHex(await crypto.subtle.digest("SHA-256",await crypto.subtle.exportKey("spki",leaseKey.publicKey)));
    let catalogActive=true;
    const leaseSigner=vi.fn(async(frame:Uint8Array<ArrayBuffer>)=>
      new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,leaseKey.privateKey,frame)));
    const realIssuer=createSharedWatchLeaseIssuer({db,actor:ctx,namespace:ns,signer:{
      publicKey:leaseKey.publicKey,fingerprint:leaseFingerprint,sign:leaseSigner,assertCurrent(){},
    },excludedIssuerFingerprints:[preFingerprint,postFingerprint],
    assertSignedWatchCatalogCurrent(){if(!catalogActive)throw Error("synthetic signed catalog removed");},
    async authorizeMachine(auth, opaque, leaseIntent){
      if(opaque!=="protected-machine-fixture" || auth.id!==credential.id || auth.installation!==scope.installation)return null;
      return {intent:leaseIntent,scope,credentialId:credential.id,machineGeneration:1,expiresAtMs:Date.now()+30_000,
       ownerHash:ha_user_hash,deviceId:device_id,corePair,release,assertCurrent(){}};
    }});
    const leaseRequest=new Request("https://shared-relay.invalid",{method:"POST",
     headers:{authorization:"Bearer "+credential.token}});
    expect(await createSharedWatchLeaseIssuer()(leaseRequest,"protected-machine-fixture","install",1)).toBe(false);
    expect(await realIssuer(leaseRequest,"wrong-machine-fixture","install",1)).toBe(false);
    catalogActive=false; expect(await realIssuer(leaseRequest,"protected-machine-fixture","install",1)).toBe(false);
    expect(leaseSigner).not.toHaveBeenCalled();
    catalogActive=true;
    expect(await realIssuer(leaseRequest,"protected-machine-fixture","install",1)).toBe(true);
    expect(leaseSigner).toHaveBeenCalledOnce();
    if(sharedRuntime){
     for(const sql of (ownerMapping+"\n"+markerSchema).replace(/^\s*--[^\n]*$/gm,"").trim()
       .split(/(?<=;)\s*(?=CREATE (?:TABLE|INDEX|TRIGGER))/))if(sql.trim())await create(sql);
     await db.prepare(`INSERT INTO shared_watch_moment_owners_v1 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)`)
      .bind(credential.id,installation,1,scope.receiver,scope.incarnation,scope.epoch,scope.key_fingerprint,
       corePair.pair_binding,corePair.pair_generation,corePair.profile_binding,ha_user_hash,device_id,realm,release.signed_build,
       scopeHash,expiresAtMs).run();
     await db.prepare("INSERT INTO protected_watch_registrations VALUES(?,?,?,?,?,?,0)")
      .bind(installation,device_id,watchDispatchScopeBinding(scope),registration_id,cipher.nonce,apns_token_sha256).run();
     const ownerSeal=await crypto.subtle.generateKey(cryptoAlgorithm,true,["sign","verify"]);
     const ownerSealSpki=new Uint8Array(await crypto.subtle.exportKey("spki",ownerSeal.publicKey));
     let revoked=false,wrongRole=false,wrongRealm=false,revokeWhenSigning=false;
     const ports={
      assertEnabled(){}, captureOwnerFence(){return ()=>{if(revoked)throw Error("synthetic owner withdrawn");};},
      captureRegistrationFence(a:ProtectedWatchMomentActorAdmission,hash:string){
       return a.scope.installation===installation&&a.deviceId===device_id&&hash===nonceHash?()=>{}:null;
      },
      async readRelease(digest:string){
       if(digest!==scopeHash)return null;
       return {role:wrongRole?"watch_smart_stack" as never:role,release:wrongRealm?{...release,
        apns_environment:(realm==="sandbox"?"production":"sandbox") as typeof realm}:release,expiresAtMs,assertCurrent(){}};
      },
      actorConfig:()=>options,
      ownerSnapshotSigner:{publicKeySpki:ownerSealSpki,assertCurrent(){},
       async sign(frame:Uint8Array<ArrayBuffer>){
        const signed=new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,ownerSeal.privateKey,frame));
        if(revokeWhenSigning)revoked=true;
        return signed;
       }},
      providerFetch,
     };
     const nonceHash=await sha256Hex(cipher.nonce);
     const authority=()=>createD1WatchMomentAuthority({...appEnv,WATCH_MOMENTS_OWNER:ns as never},ports)!;
     const issue=async(action:ProtectedWatchMomentAction|"owner_snapshot",data:unknown,key=core.privateKey,changes:Record<string,unknown>={})=>{
      const issued=Date.now(),claims={version:1,installation,credential_id:credential.id,machine_generation:1,action,
       request_sha256:action==="owner_snapshot"?await sharedWatchOwnerRequestDigest(data):await protectedWatchMomentActorRequestSha256(action,data),
       issued_at_ms:issued,submit_before_ms:issued+10_000,...changes};
      return "v1."+base64Url(encode(claims).buffer)+"."+base64Url(await crypto.subtle.sign(signatureAlgorithm,key,sharedWatchMachineSigningBytes(claims)));
     };
     const enrollment=async(action:ProtectedWatchMomentAction,data:unknown,proof?:string)=>
      runSharedWatchEnrollment(authority(),{DB:db},ctx,proof??await issue(action,data),action,canonical(data));
     const publication=async(action:ProtectedWatchMomentAction,data:unknown,proof?:string)=>
      createSharedWatchPublication({...ports,authority:authority()})(ctx,proof??await issue(action,data),action,canonical(data));
     const ownerRequest={version:1,device_id,client_nonce:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer)};
     const snapshot=async (data=ownerRequest,opaque?:string)=>authority().signOwnerSnapshot(ctx,opaque??await issue("owner_snapshot",data),canonical(data),signal);
     const before=await snapshot();
     expect(before?.payload).toMatchObject({installation,ha_user_hash,device_id,apns_environment:realm,
      watch_build:release.signed_build,first_key_sha256:null,preference:{enabled:1,revision:1}});
     const s=before!.signature_b64url;
     const raw=Uint8Array.from(atob(s.replaceAll("-","+").replaceAll("_","/")),c=>c.charCodeAt(0));
     expect(await crypto.subtle.verify(signatureAlgorithm,ownerSeal.publicKey,raw,sharedWatchOwnerSnapshotSigningBytes(before!.payload))).toBe(true);
     expect(await snapshot({...ownerRequest,client_nonce:base64Url(new Uint8Array(32).buffer)},await issue("owner_snapshot",ownerRequest))).toBeNull();
     expect((await enrollment("native_challenge",null,await issue("native_challenge",null,machine.privateKey))).status).toBe(403);
     expect((await enrollment("native_challenge",null,await issue("native_challenge",null,core.privateKey,
      {installation:"native-watch-lab-shared-runtime-"+(realm==="sandbox"?"b":"a")}))).status).toBe(403);
     wrongRole=true;expect((await enrollment("native_challenge",null)).status).toBe(403);wrongRole=false;
     wrongRealm=true;expect((await enrollment("native_challenge",null)).status).toBe(403);wrongRealm=false;
     expect((await enrollment("pre_key_scope",ownerRequest.client_nonce)).status).toBe(200);
     const event={version:"djc-watch-moment/1",event_type:"dj_moment_published",ha_install_id:installation,ha_user_hash,device_id,locale,
      event_id:"generic-native-watch-event",session_id:"watch-session",moment_id:"watch-moment",created_at_ms:Date.now(),expires_at_ms:now+30_000};
     expect((await publication("publication_challenge",event)).status).toBe(403);
     const originalResponse=await enrollment("native_challenge",null);
     expect(originalResponse.status).toBe(200);
     const original=await originalResponse.json<WatchMomentNativeChallenge>();
     const proof={version:1,operation_id:original.operation_id,key_id_b64,attestation_b64:"AA=="};
     appleMode="rejected";expect((await enrollment("native_register",proof)).status).toBe(403);
     appleMode="good";
     const register=await enrollment("native_register",proof);expect(register.status).toBe(200);
     const {state:_,expires_at_ms:nativeExpiry,...query}=await register.json<Record<string,unknown>>();
     expect((await enrollment("native_status",query)).status).toBe(200);
     expect((await snapshot())?.payload.first_key_sha256).toMatch(/^[a-f0-9]{64}$/);
     expect((await publication("publication_challenge",{...event,ha_install_id:"another-installation"})).status).toBe(403);
     expect((await publication("publication_challenge",{...event,device_id:"djconnect-watchos-ZZZZZZ654321"})).status).toBe(403);
     expect((await publication("publication_challenge",{...event,ha_user_hash:"9".repeat(64)})).status).toBe(403);
     expect(providerFetch).not.toHaveBeenCalled();
     const answer=await publication("publication_challenge",event);expect(answer.status).toBe(200);
     const ch=await answer.json<{audience:string;event_sha256:string;challenge:string;deadline_ms:number}>();
     const frame=momentProducerTranscript(ch.audience,ch.event_sha256,ch.challenge,"send",ch.deadline_ms);
     const signature=base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,frame));
     const command={event,challenge:ch.challenge,signature};
     const accepted=await publication("publication_dispatch",command);expect(accepted.status).toBe(200);
     expect(await accepted.json()).toMatchObject({state:"provider_accepted",transport_expires_at_ms:Math.min(event.expires_at_ms,Number(nativeExpiry))});
     expect(providerFetch).toHaveBeenCalledOnce();
     const [target,init]=providerFetch.mock.calls[0]!;
     expect(new URL(String(target)).origin).toBe(realm==="sandbox"?"https://api.sandbox.push.apple.com":"https://api.push.apple.com");
     expect(new Headers(init?.headers).get("apns-topic")).toBe("dev.djconnect.ios.watch");
     expect(new Headers(init?.headers).get("apns-push-type")).toBe("alert");
     expect(new Headers(init?.headers).get("apns-expiration")).toBe(String(Math.floor(Math.min(event.expires_at_ms,Number(nativeExpiry))/1000)));
     expect((await publication("publication_dispatch",command)).status).toBe(403);
     revokeWhenSigning=true;expect(await snapshot()).toBeNull();
     expect(await snapshot()).toBeNull();
     expect((await publication("publication_challenge",event)).status).toBe(403);
     expect(providerFetch).toHaveBeenCalledOnce();
     return;
    }
    const send=(path:ProtectedWatchMomentAction,data:unknown)=>
     wireProof(path,data).then(cap=>forwardSharedWatchEnrollment(serving,cap,path,JSON.stringify(data)));
    const nonce=base64Url(Uint8Array.from({length:32},(_,i)=>i).buffer);
    expect(sharedDefault.fetch().status).toBe(404);
    expect((await forwardSharedWatchEnrollment(null,"opaque","native_challenge","null")).status).toBe(403);
    expect((await runSharedWatchEnrollment(null,{DB:db},ctx,"opaque","native_challenge","null")).status).toBe(403);
    expect((await forwardSharedWatchEnrollment(serving,"opaque","publication_dispatch","null")).status).toBe(403);
    expect((await runSharedWatchEnrollment(serving,{DB:db},ctx,"opaque","publication_challenge","null")).status).toBe(403);
    expect(serving.verifyOutbound).not.toHaveBeenCalled();expect(serving.selectCurrent).not.toHaveBeenCalled();
    expect(privateActorDefault.fetch().status).toBe(404);
    expect((await createProtectedWatchMomentActorDispatcher().watchMoment({},"pre_key_scope",nonce,signal)).status).toBe(403);
    expect((await actor.watchMoment({},"invalidate",null,signal)).status).toBe(403);
    expect((await actor.watchMoment({},"native_challenge",{},signal)).status).toBe(403);
    expect(authenticate).not.toHaveBeenCalled();
    const preCredential=await issue("pre_key_scope",nonce);
    expect((await actor.watchMoment(preCredential,"native_challenge",null,signal)).status).toBe(403);
    expect((await actor.watchMoment(preCredential,"pre_key_scope",base64Url(new Uint8Array(32).buffer),signal)).status).toBe(403);
    for(const bad of ["stale-consent","wrong-owner","expired","wrong-release","wrong-digest","rotation-denied","release-denied"] as const){
     mode=bad;
     expect((await actor.watchMoment(preCredential,"pre_key_scope",nonce,signal)).status,bad).toBe(403);
    }
    expect(preSign).not.toHaveBeenCalled();expect(postSign).not.toHaveBeenCalled();
    mode="matching";
    const sealResponse=await send("pre_key_scope",nonce);
    expect(sealResponse.status).toBe(200);
    const seal=await sealResponse.json() as {payload:Record<string,unknown>;signature_b64url:string};
    expect(seal.payload).toMatchObject({nonce,scope:role,consent_generation,registration_id,apns_token_sha256});
    const raw=Uint8Array.from(atob(seal.signature_b64url.replaceAll("-","+").replaceAll("_","/")),c=>c.charCodeAt(0));
    expect(await crypto.subtle.verify(signatureAlgorithm,preKey.publicKey,raw,watchMomentPreKeyScopeSigningBytes(seal.payload))).toBe(true);
    expect(ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE name='watch_moment_native_receipt_protected_v2'").toArray()).toHaveLength(0);
    expect(serving.verifyOutbound).toHaveBeenCalledTimes(2);expect(serving.selectCurrent).toHaveBeenCalledTimes(2);
    expect((await forwardSharedWatchEnrollment(serving,await wireProof("pre_key_scope",nonce),"native_challenge","null")).status).toBe(403);
    expect(serving.selectCurrent).toHaveBeenCalledTimes(2);
    const originalResponse=await send("native_challenge",null);
    expect(originalResponse.status).toBe(200);
    const original=await originalResponse.json<WatchMomentNativeChallenge>();
    const proof={version:1,operation_id:original.operation_id,key_id_b64,attestation_b64:"AA=="};
    appleMode="rejected";
    expect((await send("native_register",proof)).status).toBe(403);
    expect(postSign).not.toHaveBeenCalled();
    trace.length=0;appleMode="good";
    const register=await send("native_register",proof);
    expect(register.status).toBe(200);
    expect(trace).toEqual(["apple_verified_boundary","post_key_signer"]);
    const receipt=await register.json<Record<string,unknown>>();
    const {state:_,expires_at_ms:__,...query}=receipt;
    expect(await (await send("native_status",query)).json()).toEqual(receipt);
    expect(providerFetch).not.toHaveBeenCalled();

    const {sign:_preCapability,...metadataPre}=pre,{sign:_postCapability,publicKeySpki:_postSpki,...metadataPost}=post;
    const readOnly=createProtectedWatchMomentActorDispatcher({...options,preKey:metadataPre,postKeyIssuer:metadataPost});
    const read=(path:ProtectedWatchMomentAction,data:unknown)=>issue(path,data).then(cap=>readOnly.watchMoment(cap,path,data,signal));
    expect((await read("native_challenge",null)).status).toBe(403);
    expect((await read("native_register",proof)).status).toBe(403);
    expect((await read("pre_key_scope",nonce)).status).toBe(403);
    expect(await (await read("native_status",query)).json()).toEqual(receipt);
    const event={version:"djc-watch-moment/1",event_type:"dj_moment_published",ha_install_id:installation,ha_user_hash,device_id,locale,
     event_id:"verified-private-dispatcher-event",session_id:"watch-session",moment_id:"watch-moment",created_at_ms:Date.now(),expires_at_ms:now+30_000};
    mode="stale-consent";
    expect((await read("publication_challenge",event)).status).toBe(403);
    mode="matching";
    const challenge=await (await read("publication_challenge",event)).json<{audience:string;event_sha256:string;challenge:string;deadline_ms:number}>();
    const producer=momentProducerTranscript(challenge.audience,challenge.event_sha256,challenge.challenge,"send",challenge.deadline_ms);
    const signature=base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,producer));
    expect(await (await read("publication_dispatch",{event,challenge:challenge.challenge,signature})).json()).toMatchObject({state:"provider_accepted"});
    expect((await read("publication_dispatch",{event,challenge:challenge.challenge,signature})).status).toBe(403);
    expect(providerFetch).toHaveBeenCalledOnce();expect(preSign).toHaveBeenCalledOnce();expect(postSign).toHaveBeenCalledOnce();
    expect(grantFor).not.toHaveBeenCalled();
    const dispatchFence=new WatchDispatchFence(ctx.storage,scope), retirementAudience="fixture-watch-retirement";
    const retire=createWatchRetirement({db,audience:retirementAudience,now:()=>Math.floor(Date.now()/1000),
      async resolveEnrolledKey(){return new Uint8Array(spki);},async isRestoreCurrent(){return true;},
      async blockDispatch(claims,hash){return dispatchFence.block(claims,hash);},
      async hasDispatchBlock(claims,op,hash){return dispatchFence.hasBlock(claims,op,hash);},
      sharedEnrollmentFence:{journal:ledger!,assertCurrent(){}},
    });
    const retirement=encode({...scope,operation:"explicit-signed-native-off",audience:retirementAudience,action:"retire",expiry:Math.floor(Date.now()/1000)+25});
    const retirementProof=new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,
      await frameLifecycleProof(retirement,retirementAudience,Math.floor(Date.now()/1000))));
    const wrongProof=Uint8Array.from(retirementProof); wrongProof[0]^=1;
    expect(await retire(retirement,wrongProof,scope,signal)).toBe("denied");
    expect(await retire(retirement,retirementProof,scope,signal)).toBe("committed");
    expect(ledger?.hasLifecycleRetirement("explicit-signed-native-off",await sha256Hex(new TextDecoder().decode(retirement)))).toBe(true);
    expect((await send("native_status",query)).status).toBe(403);
    return;
   }
   if(scenario.startsWith("protected-")) {
    const machine=await crypto.subtle.generateKey(cryptoAlgorithm,true,["sign","verify"]);
    const signerSpki=await crypto.subtle.exportKey("spki",operator.publicKey),signerHash=toHex(await crypto.subtle.digest("SHA-256",signerSpki));
    const stable=await readWatchPreferenceState(db,scope),acceptance=stable&&readWatchPreferenceAcceptance(ctx.storage,scope,stable);
    let signerMode:"good"|"wrong-key"="good";
    const signer=vi.fn(async(frame:Uint8Array<ArrayBuffer>)=>{
     trace.push("post_key_signer");
     const [label,payload]=JSON.parse(new TextDecoder().decode(frame));
     expect(label).toBe("DJC-WATCH-MOMENTS-RECIPIENT-GRANT-V1");
     expect(payload).toMatchObject({scope:"watch_moment_alert",apple_key_sha256:key_hash,consent_committed_at_ms:acceptance?.accepted_at_ms});
     expect(frame).toEqual(watchMomentRecipientGrantSigningBytes(payload));
     expect(new TextDecoder().decode(frame)).not.toContain(key_id_b64);
     if(scenario==="protected-signer-rotation-race")await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind("2".repeat(64),registration_id).run();
     return new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,signerMode==="wrong-key"?provider.privateKey:operator.privateKey,frame));
    });
    const issuer={installation:scope.installation,publicKeySpki:new Uint8Array(signerSpki),publicKeySha256:signerHash,expiresAtMs:now+60_000,
     assertCurrent(){},sign:signer};
    const selection={consent_generation,registration_id,apns_token_sha256,apns_environment:"sandbox" as const,
     protected_release_receipt_sha256:scopeHash};
    const role="watch_moment_alert" as const;
    type FixtureToken={nonce:string;signature:ArrayBuffer;cutoff:number};
    const frame=(action:WatchMomentFirstKeyAction,digest:string,nonce:string,cutoff:number)=>encode([
     "protected-machine-synthetic-v1",role,scope.installation,scope.receiver,scope.incarnation,scope.epoch,scope.key_fingerprint,
     action,digest,nonce,cutoff,
    ]);
    const submit=async(action:WatchMomentFirstKeyAction,value:unknown)=>{
     const nonce=crypto.randomUUID(),cutoff=Date.now()+10_000;
     return {nonce,cutoff,signature:await crypto.subtle.sign(signatureAlgorithm,machine.privateKey,
      frame(action,await watchMomentFirstKeyIntentSha256(action,value),nonce,cutoff))};
    };
    let mode:"matching"|"wrong-role"|"wrong-registry"|"wrong-owner"|"wrong-consent"|"wrong-release"|"expired"|"wrong-digest"|"revoked"="matching";
    let assertions=0,turnOffAt=Infinity;
    const authorize=vi.fn(async (untrusted:unknown,intent:{role:typeof role;action:WatchMomentFirstKeyAction;requestSha256:string})=>{
     if(!untrusted||typeof untrusted!=="object")return null;
     const token=untrusted as FixtureToken;
     if(!(token.signature instanceof ArrayBuffer)||!await crypto.subtle.verify(signatureAlgorithm,machine.publicKey,
       token.signature,frame(intent.action,intent.requestSha256,token.nonce,token.cutoff)))return null;
     return {scope:mode==="wrong-owner"?{...scope,receiver:"other-receiver"}:scope,role:mode==="wrong-role"?"widget":role,
      action:intent.action,requestSha256:mode==="wrong-digest"?"0".repeat(64):intent.requestSha256,credentialId:credential.id,haUserHash:ha_user_hash,deviceId:device_id,
      selection:{...selection,...(mode==="wrong-registry"?{registration_id:"stale-registration"}:{}),
       ...(mode==="wrong-consent"?{consent_generation:"2".repeat(64)}:{}),
       ...(mode==="wrong-release"?{protected_release_receipt_sha256:"3".repeat(64)}:{})},
      submitBeforeMs:mode==="expired"?Date.now()-1:token.cutoff,trust:{...selected.trust,assertCurrent(){
       if(mode==="revoked"||++assertions>=turnOffAt)throw new Error("protected current authority revoked");
      }}} as ProtectedWatchMomentFirstKeyAdmission;
    });
    const choose=()=>createProtectedWatchMomentFirstKeyOwner({db,actor:ctx,namespace:ns,now:Date.now,authorize,postKeyIssuer:issuer});
    const input=await submit("challenge",null),table="watch_moment_native_receipt_protected_v2";
    const {sign:_sign,publicKeySpki:_spki,...readPin}=issuer;
    const readScope={db,actor:ctx,namespace:ns,scope,credentialId:credential.id,haUserHash:ha_user_hash,deviceId:device_id,
     trust:{release,assertCurrent(){}},now:Date.now};
    const readFresh=()=>createWatchMomentProtectedReceiptReader({...readScope,issuer:readPin});
    const tableExists=()=>ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE type='table' AND name=?",table).toArray().length===1;
    expect(await createProtectedWatchMomentFirstKeyOwner().challenge(input,signal)).toBeNull();
    expect(await readDurableWatchMomentRecipient(readFresh(),signal)).toBeNull();
    expect(tableExists()).toBe(false); // pure reader does not initialize the journal
    if(scenario==="protected-missing-acceptance"){
     expect(acceptance).toBeNull();
     expect(await choose().challenge(input,signal)).toBeNull();
     expect(fake).not.toHaveBeenCalled();expect(signer).not.toHaveBeenCalled();
     return;
    }
    expect(acceptance).not.toBeNull();
    expect(await choose().challenge({signature:new ArrayBuffer(64),nonce:input.nonce,cutoff:input.cutoff},signal)).toBeNull();
    for(const bad of ["wrong-role","wrong-registry","wrong-owner","wrong-consent","wrong-release","expired","wrong-digest","revoked"] as const){
     mode=bad;
     expect(await choose().challenge(input,signal),bad).toBeNull();
    }
    expect(ctx.storage.sql.exec(`SELECT count(*) AS rows FROM ${table}`).one().rows).toBe(0);
    mode="matching";
    const original=await choose().challenge(input,signal);
    expect(original).toMatchObject({audience:"djconnect-watch-moment-alert-first-key",consent_generation,ha_user_hash,device_id,registration_id,apns_token_sha256});
    expect(Object.keys(original!).length).toBe(19);
    const proof={version:1,operation_id:original!.operation_id,key_id_b64,attestation_b64:"AA=="};
    const signed=await submit("register",proof),beforeRejected=authorize.mock.calls.length;
    expect(await choose().register(signed,{...proof,receiver:scope.receiver},signal)).toBeNull();
    expect(await choose().register(signed,{...proof,attestation_b64:"ABC="},signal)).toBeNull(); // noncanonical pad bits
    expect(authorize).toHaveBeenCalledTimes(beforeRejected);
    expect(await choose().register(input,proof,signal)).toBeNull(); // challenge material cannot be transplanted
    expect(await choose().register(signed,{...proof,attestation_b64:"AQ=="},signal)).toBeNull();
    mode="wrong-consent";
    expect(await choose().register(signed,proof,signal)).toBeNull();
    expect(grantFor).not.toHaveBeenCalled();
    expect(fake).not.toHaveBeenCalled();
    mode="matching";
    if(scenario==="protected-core-port"){
     for(const invalid of ["rejected","wrong-build","expired-status"] as const){
      appleMode=invalid;
      expect(await choose().register(signed,proof,signal)).toBeNull();
      expect(signer).not.toHaveBeenCalled();
     }
     appleMode="good";signerMode="wrong-key";trace.length=0;
     expect(await choose().register(signed,proof,signal)).toBeNull();
     expect(trace).toEqual(["apple_verified_boundary","post_key_signer"]);
     signerMode="good";
    }
    trace.length=0;
    let run:ReturnType<ReturnType<typeof choose>["register"]>;
    if(scenario==="protected-core-port"){
     const entered=Promise.withResolvers<void>(),pause=Promise.withResolvers<void>();
     appleGate=()=>{entered.resolve();return pause.promise;};
     run=choose().register(signed,proof,signal);
     await entered.promise;
     try {
      expect(await choose().register(signed,proof,signal)).toBeNull();
      expect(trace).toEqual(["apple_verified_boundary"]);
     }finally{pause.resolve();appleGate=undefined;}
    }else run=choose().register(signed,proof,signal);
    const exact=await run;
    const query={version:1,scope:role,operation_id:proof.operation_id,consent_generation,
     first_key_transcript_sha256:await sha256Hex(new TextDecoder().decode(watchMomentFirstKeySigningBytes(original!))),apple_key_sha256:key_hash};
    if(scenario==="protected-apple-off-race"||scenario==="protected-signer-rotation-race"){
     expect(exact).toBeNull();
     expect(trace).toEqual(scenario==="protected-apple-off-race"?["apple_verified_boundary"]:["apple_verified_boundary","post_key_signer"]);
     if(scenario==="protected-signer-rotation-race") {
      await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind(apns_token_sha256,registration_id).run();
      expect(ctx.storage.sql.exec(`SELECT state FROM ${table} WHERE operation_id=?`,proof.operation_id).one().state).toBe("retired");
     }
     expect(await choose().status(await submit("status",query),query,signal)).toBeNull();
     expect(grantFor).not.toHaveBeenCalled();
     return;
    }
    expect(trace).toEqual(["apple_verified_boundary","post_key_signer"]);
    expect(exact).toEqual({...query,state:"retained",expires_at_ms:now+45_000});
    expect(await choose().register(signed,proof,signal)).toBeNull();
    const signedStatus=await submit("status",query);
    expect(await choose().status(signedStatus,query,signal)).toEqual(exact); // new wrapper, no repeat proof
    const status=readFresh(),state=()=>ctx.storage.sql.exec(`SELECT state FROM ${table} WHERE operation_id=?`,proof.operation_id).one().state;
    expect(Object.keys(status).sort()).toEqual(["kind","status"]); // no challenge/register/invalidate/sign methods
    expect(await status.status(query,signal)).toEqual(exact);
    expect(await readDurableWatchMomentRecipient(status,signal)).toMatchObject({original:{device_id,registration_id}});
    expect(await createWatchMomentProtectedReceiptReader({...readScope,issuer:{...readPin,publicKeySha256:"8".repeat(64)}}).status(query,signal)).toBeNull();
    expect(await createWatchMomentProtectedReceiptReader({...readScope,issuer:{...readPin,expiresAtMs:now-1}}).status(query,signal)).toBeNull();
    expect(await createWatchMomentProtectedReceiptReader({...readScope,issuer:{...readPin,assertCurrent(){throw new Error("rotated issuer");}}}).status(query,signal)).toBeNull();
    expect(await createWatchMomentProtectedReceiptReader({...readScope,deviceId:"djconnect-watchos-ZZZZZZZZZZZZ",issuer:readPin}).status(query,signal)).toBeNull();
    expect(await createWatchMomentProtectedReceiptReader({...readScope,trust:{...readScope.trust,release:{...release,signed_build:"90112"}},issuer:readPin}).status(query,signal)).toBeNull();
    expect(await originalOwner.challenge(signal)).toBeNull();
    expect(await originalOwner.invalidate(signal)).toBe(false);
    expect(await originalOwner.status(query,signal)).toBeNull();
    expect(await readDurableWatchMomentRecipient(originalOwner,signal)).toBeNull();
    const {publicKeySpki:_rawPublic,...writerIssuer}=issuer;
    const correctWriter=createWatchMomentNativeReceiptOwner({...selected,resolveSignedGrant:undefined,postKeyIssuer:writerIssuer});
    const wrongWriter=createWatchMomentNativeReceiptOwner({...selected,resolveSignedGrant:undefined,postKeyIssuer:{...writerIssuer,publicKeySha256:"8".repeat(64)}});
    expect(await wrongWriter.invalidate(signal)).toBe(false);
    expect(await wrongWriter.challenge(signal)).toBeNull();
    expect(await wrongWriter.status(query,signal)).toBeNull();
    expect(state()).toBe("retained");
    // Real owner dispatch consumes the signer-free reader; nobody needs a
    // fake signer or a private key in an actor serving these operations.
    const senderKey=new Uint8Array(await crypto.subtle.exportKey("pkcs8",provider.privateKey));
    const appEnv={DB:db,APNS_ENVIRONMENT:"sandbox",APNS_TEAM_ID:"fixture-team",APNS_KEY_ID:"fixture-key",APNS_TOKEN_ENCRYPTION_KEY:cipherKey,
     APNS_PRIVATE_KEY:"-----BEGIN PRIVATE KEY-----\n"+btoa(String.fromCharCode(...senderKey))+"\n-----END PRIVATE KEY-----"} as AppEnv;
    const providerFetch=vi.fn(async(_input:RequestInfo|URL,_init?:RequestInit)=>new Response("{}",{status:200}));
    const event={version:"djc-watch-moment/1",event_type:"dj_moment_published",ha_install_id:scope.installation,ha_user_hash,device_id,
     locale,event_id:"protected-event",session_id:"watch-session",moment_id:"watch-moment",created_at_ms:Date.now(),expires_at_ms:now+30_000};
    await expect(createOwnedWatchMomentChannel({env:appEnv,actor:ctx,namespace:ns,scope,nativeReceipts:originalOwner as unknown as WatchMomentProtectedReceiptReader,
     assertAuthorityCurrent(){},now:Date.now},providerFetch).challenge(event,signal)).rejects.toThrow("watch_moment_owner_unavailable");
    const channel=createOwnedWatchMomentChannel({env:appEnv,actor:ctx,namespace:ns,scope,nativeReceipts:readFresh(),assertAuthorityCurrent(){},now:Date.now},providerFetch);
    const publication=await channel.challenge(event,signal);
    const publicationFrame=momentProducerTranscript(publication.audience,publication.event_sha256,publication.challenge,"send",publication.deadline_ms);
    const publicationSignature=base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,publicationFrame));
    expect(await channel.dispatch({event,challenge:publication.challenge,signature:publicationSignature},signal)).toMatchObject({state:"provider_accepted"});
    expect(providerFetch).toHaveBeenCalledOnce();
    // A provider retry may fall outside the first challenge, but must
    // retain the same event, native receipt deadline and registration.
    let at=Date.now();
    const retryEvent={...event,event_id:"protected-retry",moment_id:"retry-moment",expires_at_ms:now+120_000};
    const retryOwner=createOwnedWatchMomentChannel({env:appEnv,actor:ctx,namespace:ns,scope,nativeReceipts:readFresh(),
     assertAuthorityCurrent(){},now:()=>at},providerFetch);
    async function authorizeRetry(){
     const issued=await retryOwner.challenge(retryEvent,signal);
     const bytes=momentProducerTranscript(issued.audience,issued.event_sha256,issued.challenge,"send",issued.deadline_ms);
     const signature=base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,bytes));
     return {event:retryEvent,challenge:issued.challenge,signature};
    }
    const first=await authorizeRetry();
    providerFetch.mockResolvedValueOnce(new Response("{}",{status:503,headers:{"retry-after":"6"}}));
    expect(await retryOwner.dispatch(first,signal)).toMatchObject({state:"retryable",provider_status:503,
     transport_expires_at_ms:now+45_000,retry_at_ms:at+6_000});
    const expired=await authorizeRetry();
    at+=6_000;
    await expect(retryOwner.dispatch(expired,signal)).rejects.toThrow("watch_moment_owner_unavailable");
    expect(providerFetch).toHaveBeenCalledTimes(2);
    const fresh=await authorizeRetry();
    expect(fresh.challenge).not.toBe(first.challenge);
    expect(await retryOwner.dispatch(fresh,signal)).toMatchObject({state:"provider_accepted",provider_status:200,
     transport_expires_at_ms:now+45_000,retry_at_ms:null});
    expect(await retryOwner.dispatch(await authorizeRetry(),signal)).toMatchObject({state:"provider_accepted"});
    expect(providerFetch).toHaveBeenCalledTimes(3);
    for(const [,init] of providerFetch.mock.calls.slice(1)){
     expect(new Headers(init?.headers).get("apns-expiration")).toBe(String(Math.floor((now+45_000)/1000)));
     expect(JSON.parse(String(init?.body))).toMatchObject({moment_id:"retry-moment",transport_expires_at_ms:now+45_000});
    }
    mode="wrong-registry";
    expect(await choose().status(signedStatus,query,signal)).toBeNull();
    mode="matching";
    expect(await choose().status(signedStatus,{...query,apple_key_sha256:"f".repeat(64)},signal)).toBeNull();
    turnOffAt=assertions+2;
    expect(await choose().status(signedStatus,query,signal)).toBeNull();
    turnOffAt=Infinity;
    expect(await choose().status(signedStatus,query,signal)).toEqual(exact);
    // A read with a transiently changed D1 observation never tombstones. The
    // independently authorized lifecycle mutation supplies the actual fence.
    await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind("2".repeat(64),registration_id).run();
    expect(await status.status(query,signal)).toBeNull();
    expect(state()).toBe("retained");
    expect(await correctWriter.invalidate(signal)).toBe(true);
    await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind(apns_token_sha256,registration_id).run();
    expect(state()).toBe("retired");
    expect(await status.status(query,signal)).toBeNull();
    await expect(channel.challenge({...event,event_id:"after-real-rotation"},signal)).rejects.toThrow("watch_moment_owner_unavailable");
    expect(await apply(preference("user-disabled-protected-core-port",false,1))).toMatchObject({revision:2,enabled:0});
    expect(await choose().status(signedStatus,query,signal)).toBeNull();
    expect(fake).toHaveBeenCalledTimes(5);
    expect(signer).toHaveBeenCalledTimes(2);
    expect(grantFor).not.toHaveBeenCalled();
    return;
   }
   const original=(await originalOwner.challenge(signal))!;
   expect(original).toMatchObject({audience:"djconnect-watch-moment-alert-first-key",consent_generation,ha_user_hash,device_id,registration_id,
    apns_token_sha256,apns_environment:"sandbox",watch_build:"90111",app_attest_environment:"development"});
   expect(await originalOwner.challenge(signal)).toEqual(original);
   const proof={version:1,operation_id:original.operation_id,key_id_b64,attestation_b64:"AA=="};
   expect(await originalOwner.register({...proof,attestation_b64:"invalid!"},signal)).toBeNull();
   expect(grantFor).not.toHaveBeenCalled();
   const got=await originalOwner.register(proof,signal);
   const query={version:1,scope:"watch_moment_alert",operation_id:original.operation_id,consent_generation,
    first_key_transcript_sha256:await sha256Hex(new TextDecoder().decode(watchMomentFirstKeySigningBytes(original))),apple_key_sha256:key_hash};
   const restart=createWatchMomentNativeReceiptOwner({...selected,resolveSignedGrant:async()=>{throw new Error("must not re-attest on restart");}});
   if(scenario==="token-rotation-race"){
    expect(got).toBeNull();
    expect(await restart.status(query,signal)).toBeNull();
    expect(ctx.storage.sql.exec("SELECT state FROM watch_moment_native_receipt_v1 WHERE operation_id=?",original.operation_id).one().state).toBe("retired");
    await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind(apns_token_sha256,registration_id).run();
    expect(await restart.status(query,signal)).toBeNull();
    expect(await readDurableWatchMomentRecipient(restart,signal)).toBeNull();
    return;
   }
   expect(got).toEqual({...query,state:"retained",expires_at_ms:now+45_000});
   expect(Object.keys(got!).sort()).toEqual(["apple_key_sha256","consent_generation","expires_at_ms","first_key_transcript_sha256","operation_id","scope","state","version"]);
   expect(await originalOwner.register(proof,signal)).toBeNull();
   expect(await restart.status({...query,apple_key_sha256:"9".repeat(64)},signal)).toBeNull();
   expect(await restart.status(query,signal)).toEqual(got);
   expect(await readDurableWatchMomentRecipient(createWatchMomentNativeReceiptOwner(),signal)).toBeNull();
   expect(await readDurableWatchMomentRecipient(restart,signal)).toMatchObject({original:{device_id,registration_id},expires_at_ms:now+45_000});
   const stored=JSON.stringify(ctx.storage.sql.exec("SELECT * FROM watch_moment_native_receipt_v1").one());
   for(const secret of [key_id_b64,proof.attestation_b64,credential.token,original.challenge_nonce])expect(stored).not.toContain(secret);
   expect(grantFor).toHaveBeenCalledTimes(1);
   if(scenario==="signed-token-delete"||scenario==="signed-token-rotate"||scenario==="signed-token-aba"){
    const retained=(await readDurableWatchMomentRecipient(restart,signal))!;
    const cmd={version:1,audience:"djconnect-native-watch-registration-transition-v1",role:"watch_moment_alert",action:"delete",scope,
      operation:"native-delete-once",credential:credential.id,machine_generation:1,owner:ha_user_hash,device:device_id,realm:"sandbox",
      release:scopeHash,receipt:retained.proof_binding_sha256,old_registration:registration_id,old_token:apns_token_sha256,
      old_nonce:await sha256Hex(cipher.nonce),new_token:null,expires_ms:Date.now()+10_000};
    const ownerPorts={db,actor:ctx,namespace:ns,scope,credential:credential.id,machineGeneration:1,owner:ha_user_hash,device:device_id,
      release,nativeReceiptOwner:restart,encryptionKey:cipherKey,assertCurrent(){}};
    const invoke=createSharedWatchRegistrationTransition(ownerPorts);
    const applyMigration = async (input:string) => {
     const sql=input.replace(/^\s*--[^\n]*$/gm,"");
     for(const statement of sql.trim().split(/(?<=;)\s*(?=CREATE (?:TABLE|INDEX|TRIGGER))/))
      if(statement.trim())await db.prepare(statement.replace(/CREATE (TABLE|INDEX|TRIGGER) /,"CREATE $1 IF NOT EXISTS ")).run();
    };
    await applyMigration(markerSchema);
    await applyMigration(ordinaryRevocations);
    const sign=async(c:unknown,key=core.privateKey)=>new Uint8Array(await crypto.subtle.sign(signatureAlgorithm,key,watchRegistrationTransitionSigningBytes(c)));
    expect(await createSharedWatchRegistrationTransition()(canonical(cmd),await sign(cmd),null,null,null,signal)).toBe("denied");
    expect(await invoke(canonical(cmd),await sign(cmd,operator.privateKey),null,null,null,signal)).toBe("denied");
    const moved={...cmd,scope:{...scope,incarnation:"wrong-generation"}};
    expect(await invoke(canonical(moved),await sign(moved),null,null,null,signal)).toBe("denied");
    const wrongRealm={...cmd,realm:"production"};
    expect(await invoke(canonical(wrongRealm),await sign(wrongRealm),null,null,null,signal)).toBe("denied");
    const wrongNonce={...cmd,old_nonce:"b".repeat(64)};
    expect(await invoke(canonical(wrongNonce),await sign(wrongNonce),null,null,null,signal)).toBe("denied");
    const newAPNs="f".repeat(64),rotate={...cmd,action:"rotate",new_token:await sha256Hex(newAPNs)};
    expect(await invoke(canonical(cmd),await sign(cmd),null,null,null,signal)).toBe("denied"); // marker absent
    const active=await db.prepare("SELECT * FROM registrations WHERE id=?").bind(registration_id).first<import("../../../src/types").Registration>();
    expect(active).not.toBeNull();
    const env={APNS_ENVIRONMENT:"sandbox",APNS_TOPIC_IOS:"dev.djconnect.ios",APNS_TOPIC_MACOS:"dev.djconnect.mac",
      APNS_TOPIC_WATCHOS:"dev.djconnect.ios.watch",APNS_TOKEN_ENCRYPTION_KEY:cipherKey} as const;
    const unmarked={ha_install_id:scope.installation,ha_user_hash,device_id:"djconnect-watchos-QWERTY987654",client_type:"watchos" as const,
      apns_token:"a".repeat(64),apns_environment:"sandbox" as const,app_bundle_id:topic};
    const baseline=await upsertRegistration(db,env,unmarked,credential.id);
    expect(baseline).not.toBeNull(); // same installation, distinct unmarked device remains ordinary
    const baselineRotate=await upsertRegistration(db,env,{...unmarked,apns_token:"b".repeat(64)},credential.id);
    expect(baselineRotate?.id).not.toBe(baseline?.id);
    const other=await db.prepare("SELECT * FROM registrations WHERE id=?").bind(baselineRotate?.id).first<import("../../../src/types").Registration>();
    expect(other).not.toBeNull();
    await markRegistrationError(db,other!,"InvalidOrdinaryPushToken",true);
    expect(await db.prepare("SELECT id FROM registrations WHERE id=?").bind(baselineRotate?.id).first()).toBeNull();
    const protect={...cmd,action:"protect",operation:"protect-native-registration"};
    expect(await invoke(canonical(protect),await sign(protect),null,null,null,signal)).toBe("committed");
    expect(await invoke(canonical(rotate),await sign(rotate),newAPNs,null,null,signal)).toBe("denied"); // no App Attest
    expect(await upsertRegistration(db,env,{...unmarked,device_id,apns_token:"d".repeat(64)},credential.id)).toBeNull();
    expect(await upsertRegistration(db,env,{...unmarked,device_id,apns_token:"e".repeat(64),ha_user_hash:"9".repeat(64)},credential.id)).toBeNull();
    expect(await unregister(db,{ha_install_id:scope.installation,device_id})).toBe(0);
    expect(await readProtectedWatchInvalidation(db,{...scope,incarnation:"wrong-generation"},device_id,registration_id,cipher.nonce,apns_token_sha256))
     .toBe("unprotected");
    const untouched=await upsertRegistration(db,env,unmarked,credential.id);
    expect(untouched).not.toBeNull();
    expect((await db.prepare("UPDATE registrations SET device_id=? WHERE id=?").bind(device_id,untouched?.id).run()).meta.changes).toBe(0);
    expect((await db.prepare("UPDATE registrations SET device_id=? WHERE id=?").bind(unmarked.device_id,registration_id).run()).meta.changes).toBe(0);
    expect(await unregister(db,{ha_install_id:scope.installation,device_id:unmarked.device_id})).toBe(1);
    await markRegistrationError(db,{...active!,apns_token_nonce:"stale-nonce"},"InvalidOrdinaryPushToken",true);
    expect(await readProtectedWatchInvalidation(db,scope,device_id,registration_id,cipher.nonce,apns_token_sha256)).toBe("current");
    await markRegistrationError(db,active!,"InvalidOrdinaryPushToken",true);
    expect(await readProtectedWatchInvalidation(db,scope,device_id,registration_id,cipher.nonce,apns_token_sha256)).toBe("pending");
    expect(await db.prepare("SELECT invalid,disabled,ha_user_hash FROM registrations WHERE id=?").bind(registration_id).first())
     .toEqual({invalid:0,disabled:0,ha_user_hash});
    expect(await db.prepare("SELECT replaced_by FROM ordinary_push_revocations WHERE registration_id=?").bind(registration_id).first()).toBeNull();
    const guard=await captureSharedWatchRegistrationNegativeFence(ctx,ns,scope,registration_id,apns_token_sha256);
    expect(guard).not.toBeNull();
    if(scenario==="signed-token-rotate"){
     const keyId=btoa("R".repeat(32)),fakeAttestation=Uint8Array.of(1);
     appleMode="wrong-build";
     expect(await invoke(canonical(rotate),await sign(rotate),newAPNs,keyId,fakeAttestation,signal)).toBe("denied");
     appleMode="good";
     expect(await invoke(canonical(rotate),await sign(rotate),newAPNs,keyId,fakeAttestation,signal)).toBe("committed");
     const newRow=await db.prepare("SELECT id,apns_token_hash,apns_token_nonce FROM registrations WHERE ha_install_id=?").bind(scope.installation).first();
     expect(newRow).toMatchObject({apns_token_hash:rotate.new_token});
     expect(newRow?.id).not.toBe(registration_id);
     expect(newRow?.apns_token_nonce).not.toBe(cipher.nonce);
     expect(()=>guard!()).toThrow("watch_registration_fenced");
     expect(await invoke(canonical(rotate),await sign(rotate),newAPNs,keyId,fakeAttestation,signal)).toBe("denied");
     return;
    }
    if(scenario==="signed-token-aba"){
     const rollover=await encryptSecret("e".repeat(64),cipherKey);
     const raced=new Proxy(db,{get(target,property){
      const value=Reflect.get(target,property);
      if(property!=="batch")return typeof value==="function"?value.bind(target):value;
      return async (batch:D1PreparedStatement[])=>{
       // Same hash, different nonce, concurrent request before authorized batch:
       // database protection must block the attempted ABA, not infer an actor.
       const generic=await target.prepare("UPDATE registrations SET apns_token_nonce=? WHERE id=?").bind(rollover.nonce,registration_id).run();
       expect(generic.meta.changes).toBe(0);
       expect(await target.prepare("SELECT registration FROM protected_watch_registration_permits").first()).toBeNull();
       return target.batch(batch);
      };
     }});
     expect(await createSharedWatchRegistrationTransition({...ownerPorts,db:raced})(canonical(cmd),await sign(cmd),null,null,null,signal)).toBe("committed");
     expect(await db.prepare("SELECT id FROM registrations WHERE id=?").bind(registration_id).first()).toBeNull();
     expect(await db.prepare("SELECT registration FROM protected_watch_registration_permits").first()).toBeNull();
     expect(await upsertRegistration(db,env,{...unmarked,device_id},credential.id)).toBeNull(); // retained deny tombstone
     expect(()=>guard!()).toThrow("watch_registration_fenced");
     return;
    }
    expect(await invoke(canonical(cmd),await sign(cmd),null,null,null,signal)).toBe("committed");
    expect(()=>guard!()).toThrow("watch_registration_fenced");
    expect(await db.prepare("SELECT id FROM registrations WHERE id=?").bind(registration_id).first()).toBeNull();
    expect(await invoke(canonical(cmd),await sign(cmd),null,null,null,signal)).toBe("denied");
    return;
   }
   if(scenario==="issuer-withdrawal"){
    await db.prepare("UPDATE watch_lifecycle_issuer SET active=0 WHERE installation=?").bind(scope.installation).run();
    expect(await restart.status(query,signal)).toBeNull();
    await db.prepare("UPDATE watch_lifecycle_issuer SET active=1 WHERE installation=?").bind(scope.installation).run();
   } else if(scenario==="re-pair"){
    expect(owner.advanceGeneration(scope,{...scope,incarnation:"next-pair",epoch:2})).toBe(true);
    // The D1 snapshot still has the old positive receiver; the independent owner vetoes it.
   } else if(scenario==="expired"){
    clockOffset=60_000;
    expect(await restart.status(query,signal)).toBeNull();
    clockOffset=0;
   } else if(scenario==="explicit-token-rotation"){
    expect(await restart.invalidate(signal)).toBe(true);
    await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind("2".repeat(64),registration_id).run();
    await db.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind(apns_token_sha256,registration_id).run();
   }
   if(scenario!=="normal-restart"){
    expect(await restart.status(query,signal)).toBeNull();
    expect(await readDurableWatchMomentRecipient(restart,signal)).toBeNull();
    return;
   }
   const signer=new Uint8Array(await crypto.subtle.exportKey("pkcs8",provider.privateKey));
   const env={DB:db,APNS_ENVIRONMENT:"sandbox",APNS_TEAM_ID:"fixture-team",APNS_KEY_ID:"fixture-key",APNS_TOKEN_ENCRYPTION_KEY:cipherKey,
    APNS_PRIVATE_KEY:"-----BEGIN PRIVATE KEY-----\n"+btoa(String.fromCharCode(...signer))+"\n-----END PRIVATE KEY-----"} as AppEnv;
   const fetcher=vi.fn(async(_input:RequestInfo|URL,_init?:RequestInit)=>new Response("{}",{status:200}));
   const channel=createLegacyWatchMomentChannelForQualification({env,actor:ctx,namespace:ns,scope,nativeReceipts:restart,assertAuthorityCurrent(){},now:Date.now},fetcher);
   const event={version:"djc-watch-moment/1",event_type:"dj_moment_published",ha_install_id:scope.installation,ha_user_hash,device_id,
    locale,event_id:"watch-event",session_id:"watch-session",moment_id:"watch-moment",created_at_ms:Date.now(),expires_at_ms:now+30_000};
   await expect(createOwnedWatchMomentChannel().challenge()).rejects.toThrow("watch_moment_owner_unavailable");
   await expect(channel.challenge({...event,ha_user_hash:"9".repeat(64)},signal)).rejects.toThrow("watch_moment_owner_unavailable");
   await expect(channel.challenge({...event,created_at_ms:now-1},signal)).rejects.toThrow("watch_moment_owner_unavailable");
   const challenge=await channel.challenge(event,signal);
   expect(challenge).toMatchObject({version:"djc-watch-moment/1",audience:watchMomentPublicationAudience,event_sha256:await sha256Hex(canonical(event))});
   expect(challenge.deadline_ms-Date.now()).toBeLessThanOrEqual(5_000);
   const originalCore=momentProducerTranscript(challenge.audience,challenge.event_sha256,challenge.challenge,"send",challenge.deadline_ms);
   const signature=base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,originalCore));
   const mismatched=base64Url(await crypto.subtle.sign(signatureAlgorithm,operator.privateKey,originalCore));
   await expect(channel.dispatch({event,challenge:challenge.challenge,signature:mismatched},signal)).rejects.toThrow("watch_moment_owner_unavailable");
   await expect(channel.dispatch({event:{...event,moment_id:"other-moment"},challenge:challenge.challenge,signature},signal)).rejects.toThrow("watch_moment_owner_unavailable");
   expect(fetcher).not.toHaveBeenCalled();
   const delivered=await channel.dispatch({event,challenge:challenge.challenge,signature},signal);
   expect(delivered).toEqual({version:"djc-watch-moment/1",event_id:"watch-event",state:"provider_accepted",provider_status:200,
    transport_expires_at_ms:event.expires_at_ms,retry_at_ms:null});
   await expect(channel.dispatch({event,challenge:challenge.challenge,signature},signal)).rejects.toThrow("watch_moment_owner_unavailable");
   expect(fetcher).toHaveBeenCalledOnce();
   const [url,init]=fetcher.mock.calls[0]!;
   expect(String(url)).toBe("https://api.sandbox.push.apple.com/3/device/"+"e".repeat(64));
   expect(new Headers(init?.headers).get("apns-topic")).toBe(topic);
   expect(new Headers(init?.headers).get("apns-expiration")).toBe(String(Math.floor(event.expires_at_ms/1000)));
   const alert=JSON.parse(String(init?.body));
   expect(alert).toMatchObject({open_target:"dj_moment",event_id:"watch-event",session_id:"watch-session",moment_id:"watch-moment"});
   expect(alert).not.toHaveProperty("ha_user_hash");
   expect(await apply(preference("user-disabled-watch-moments",false,1))).toMatchObject({revision:2,enabled:0});
   await expect(channel.challenge({...event,event_id:"new-watch-event"},signal)).rejects.toThrow("watch_moment_owner_unavailable");
   expect(fetcher).toHaveBeenCalledOnce();
   expect(await restart.status(query,signal)).toBeNull();
   expect(await apply(preference("user-enabled-new-watch-moments",true,2))).toMatchObject({revision:3,enabled:1});
   expect(await restart.status(query,signal)).toBeNull();
   expect(await readDurableWatchMomentRecipient(restart,signal)).toBeNull();
   const next=await restart.challenge(signal);
   expect(next?.operation_id).not.toBe(original.operation_id);
   expect(next?.consent_generation).not.toBe(consent_generation);
  }finally{fake.mockRestore();}
 });
});

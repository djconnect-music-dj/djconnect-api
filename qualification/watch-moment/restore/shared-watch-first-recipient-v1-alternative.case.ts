import {env,runInDurableObject} from "cloudflare:test";
import {expect,it,vi} from "vitest";
import {base64Encode,sha256Hex} from "../../../src/crypto";
import {canonical} from "../../../src/surface-push/wire";
import {issueInstallToken} from "../../../src/repositories/installTokens";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {WatchRestoreAuthority} from "../../../src/watch-lifecycle/restore-authority";
import {applyWatchPreference} from "../../../src/watch-lifecycle/preference";
import {frameLifecycleProof} from "../../../src/watch-lifecycle/proof";
import {createWatchPreferenceAcceptanceOwner} from "../../../src/watch-lifecycle/preference-acceptance";
import {watchMomentFirstKeySigningBytes,type WatchMomentNativeChallenge} from "../../../src/watch-lifecycle/moment-recipient-admission";
import {createSharedWatchFirstRecipientV1Alternative,watchPendingV1RequestSha256} from "../../../src/watch-lifecycle/shared-watch-first-recipient-v1-alternative";
import * as appleEvidence from "../../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import install from "../../../migrations/0002_install_tokens.sql?raw";
import schema from "../../../src/watch-lifecycle/preference-schema.sql?raw";

it("preserves the Watch V1 wire; adopts one key after the exact independently attested challenge only",async()=>{
 const {DB:db,ACTOR:namespace}=env;
 for(const raw of [install,schema])for(const sql of raw.replace(/^--.*$/gm,"")
  .split(/(?<=;)\s*(?=CREATE (?:TABLE|INDEX|TRIGGER))/).map(s=>s.trim()).filter(Boolean))await db.prepare(sql).run();
 const newKey=()=>crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
 const [core,machine,appleFixture,wrong]=await Promise.all([newKey(),newKey(),newKey(),newKey()]);
 const alg={name:"ECDSA",hash:"SHA-256"};
 const enc=(x:unknown)=>Uint8Array.from(new TextEncoder().encode(canonical(x)));
 const sign=async(key:CryptoKey,body:Uint8Array<ArrayBuffer>)=>new Uint8Array(await crypto.subtle.sign(alg,key,body));
 const spki=new Uint8Array(await crypto.subtle.exportKey("spki",core.publicKey) as ArrayBuffer);
 const fingerprint=new Uint8Array(await crypto.subtle.digest("SHA-256",spki)).toHex();
 const scope={installation:"first-v1-ha-A",receiver:"same-watch",incarnation:"same-pair",epoch:1,key_fingerprint:fingerprint};
 const credential=await issueInstallToken(db,{ha_install_id:scope.installation});
 const other=await issueInstallToken(db,{ha_install_id:"first-v1-ha-B"});
 await db.prepare("INSERT INTO watch_lifecycle_issuer VALUES (?,1,?,'watch-lifecycle',1,?)")
  .bind(scope.installation,scope.key_fingerprint,spki.toHex()).run();
 await db.prepare("INSERT INTO watch_lifecycle_preference(installation,receiver,epoch,incarnation) VALUES (?,?,1,?)")
  .bind(scope.installation,scope.receiver,scope.incarnation).run();
 const release={platform:"watchos" as const,team_id:"ZEML4LPXH4",bundle_id:"dev.djconnect.ios.watch",
  distribution:"testflight" as const,signed_build:"93501",apns_environment:"production" as const,
  protected_release_receipt_sha256:"a".repeat(64)};
 const actor=namespace.get(namespace.idFromName((await watchRestoreActorName(scope))!));
 await runInDurableObject(actor,async(_instance,state)=>{
  const restore=new WatchRestoreAuthority(state.storage);
  expect(restore.initializeDisabled(scope)).toBe(true);
  const preferenceBody=enc({...scope,operation:"fixture-opt-in",enabled:true,expected_version:0,
   audience:"fixture-first-v1",action:"preference-write",expiry:Math.floor(Date.now()/1000)+25});
  const preference={enabled:1,sealed:0,revision:1,operation:"fixture-opt-in",body_hash:await sha256Hex(new TextDecoder().decode(preferenceBody))};
  const admittedUntil=Date.now()+25_000;
 let pendingExpires=admittedUntil,pairBinding="b".repeat(64);
  let active=true, generation=1,tokenHash="a".repeat(64),wrongAppleBuild=false;
  // Only Apple's external evidence issuer is mocked. The production-policy
  // verifier/one-use branded crypto decision and transcript are real code.
  const fake=vi.spyOn(appleEvidence,"verifyAppleAttestationEvidence").mockImplementation(async(attestation,transcript,keyId,policy)=>{
   const actualTranscript=new Uint8Array(await crypto.subtle.digest("SHA-256",transcript)).toHex();
   if(policy.app_attest_environment!=="production"||policy.app_identifier!=="ZEML4LPXH4.dev.djconnect.ios.watch"||
    !await crypto.subtle.verify(alg,appleFixture.publicKey,attestation,enc([keyId,actualTranscript])))return null;
   return {bundle_version:wrongAppleBuild?"93500":release.signed_build,public_key_spki_b64:"fixture-only",
    launch_validation_category_b64:"AgAAAA==",expires:Date.now()+60_000,statusExpiresAt:Date.now()+60_000,
    receiptCertificates:{issuer_b64:"AA==",signer_b64:"AA=="}};
  });
  try{
   let unclearAfterCommit=false,statusOverride:{hash?:string;issuedMs?:number;rewind?:boolean}={};
   const candidate=createSharedWatchFirstRecipientV1Alternative({actor:state,namespace,db,
    async resolveRetainedStatus(opaque,operationId){
     const rows=state.storage.sql.exec<{coordinate:string;operation_id:string}>("SELECT coordinate,operation_id FROM shared_watch_first_recipient_v1_alternative").toArray();
     const saved=rows[0];
     if(!saved||saved.operation_id!==operationId)return null;
     const coordinateHash=await sha256Hex(saved.coordinate);
     if(!await crypto.subtle.verify(alg,machine.publicKey,Uint8Array.from(opaque.match(/../g)??[],x=>parseInt(x,16)),
      enc(["retained",operationId,coordinateHash])))return null;
     if(statusOverride.rewind)vi.mocked(Date.now).mockReturnValue(Date.now()-10_000);
     return {coordinateHash:statusOverride.hash??coordinateHash,issuedMs:statusOverride.issuedMs??Date.now()-1,expiresMs:Date.now()+1_000,assertCurrent(){if(!active)throw Error("status authority revoked");}};
    },
    async resolvePending(opaque,intent){
     if(!await crypto.subtle.verify(alg,machine.publicKey,Uint8Array.from(opaque.match(/../g)??[],x=>parseInt(x,16)),
      enc([intent.action,intent.requestSha256,generation,tokenHash])))return null;
     const ack={registrationId:"fixture-ordinary-ack",installationId:scope.installation,userHash:"b".repeat(64),
      deviceId:"djconnect-watchos-ABCDEF123456",tokenHash,realm:"production" as const,topic:release.bundle_id,writeNonce:"exact-fixture-ack-write"};
     const pair={pair_binding:pairBinding,pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"c".repeat(32)};
     return {ordinaryAnchor:{...ack,clientType:"watchos",categoriesJSON:"[]",disabled:0,invalid:0,receiptVersion:1,
       hasCurrentRevocation:false,hasRestoredMomentsRole:false},ordinaryHost:{...ack,credentialId:credential.id,pairBinding,
       pairGeneration:pair.pair_generation,profileBinding:pair.profile_binding,machineGeneration:generation},scope,machineGeneration:generation,credentialId:credential.id,haUserHash:"b".repeat(64),
      deviceId:"djconnect-watchos-ABCDEF123456",registrationId:"fixture-ordinary-ack",apnsTokenSha256:tokenHash,
      corePair:{pair_binding:pairBinding,pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"c".repeat(32)},
      preference,release,expiresAtMs:pendingExpires,assertCurrent(){if(!active||unclearAfterCommit&&state.storage.sql.exec(
       "SELECT 1 FROM shared_watch_first_recipient_v1_alternative WHERE key_sha256 IS NOT NULL").toArray().length)throw Error("pending authority lost");}};
    },
   })!;
   const req=(token=credential.token)=>new Request("https://no-mounted-path.invalid",{method:"POST",
    headers:{authorization:"Bearer "+token}});
   const machineProof=async (action:"challenge"|"register"|"readback",body:unknown,key=machine.privateKey)=>
    (await sign(key,enc([action,await watchPendingV1RequestSha256(action,body),generation,tokenHash]))).toHex();
   expect(createSharedWatchFirstRecipientV1Alternative()).toBeNull();
   expect(await candidate.challenge(req(),await machineProof("challenge",null))).toBeNull();
   const sec=Math.floor(Date.now()/1000);
   expect(await applyWatchPreference(db,preferenceBody,await sign(core.privateKey,
    await frameLifecycleProof(preferenceBody,"fixture-first-v1",sec)),spki,"fixture-first-v1",sec,()=>{},restore,
    createWatchPreferenceAcceptanceOwner(state.storage))).toMatchObject({revision:1,enabled:1});
   expect(await candidate.challenge(req(other.token),await machineProof("challenge",null))).toBeNull();
   expect(await candidate.challenge(req(),await machineProof("challenge",null,wrong.privateKey))).toBeNull();
   let original=await candidate.challenge(req(),await machineProof("challenge",null)) as WatchMomentNativeChallenge;
   expect(original).toMatchObject({version:1,installation:scope.installation,apns_token_sha256:tokenHash,
    registration_id:"fixture-ordinary-ack",watch_build:release.signed_build});
   expect(Object.keys(original).sort()).toEqual([
    "version","audience","operation_id","installation","receiver","incarnation","epoch","key_fingerprint","ha_user_hash",
    "device_id","registration_id","apns_token_sha256","apns_environment","protected_release_receipt_sha256","challenge_nonce",
    "expires_at_ms","consent_generation","watch_build","app_attest_environment",
   ].sort());
   expect(await candidate.challenge(req(),await machineProof("challenge",null))).toEqual(original);
   generation=2;
   expect(await candidate.challenge(req(),await machineProof("challenge",null))).toBeNull();
   generation=1;
   state.storage.sql.exec("UPDATE shared_watch_first_recipient_v1_alternative SET expires_ms=? WHERE id=1",Date.now()-1);
   const stale=original;
   generation=2;
   original=await candidate.challenge(req(),await machineProof("challenge",null)) as WatchMomentNativeChallenge;
   expect(original.operation_id).not.toBe(stale.operation_id);
   generation=1;
   expect(await candidate.challenge(req(),await machineProof("challenge",null))).toBeNull();
   generation=2;
   const produce=async (challenge=original)=>{
    // Key generated AFTER receiving challenge, exactly as Swift V1.
    const keyId=base64Encode(crypto.getRandomValues(new Uint8Array(32)));
    const hash=new Uint8Array(await crypto.subtle.digest("SHA-256",watchMomentFirstKeySigningBytes(challenge))).toHex();
    return {version:1,operation_id:original.operation_id,key_id_b64:keyId,
     attestation_b64:base64Encode(await sign(appleFixture.privateKey,enc([keyId,hash])))};
   };
   const submit=async (body:Awaited<ReturnType<typeof produce>>,token=credential.token)=>
    candidate.register(req(token),await machineProof("register",body),canonical(body));
   const a=await produce(),b=await produce();
   expect(await submit(a,other.token)).toBeNull();
   generation=3;expect(await submit(a)).toBeNull();generation=2;
   pairBinding="d".repeat(64);expect(await submit(a)).toBeNull();pairBinding="b".repeat(64);
   pendingExpires=Date.now()-1;expect(await submit(a)).toBeNull();pendingExpires=admittedUntil;
   tokenHash="c".repeat(64);expect(await submit(a)).toBeNull();tokenHash=original.apns_token_sha256;
   expect(await submit(await produce({...original,registration_id:"wrong-id"}))).toBeNull();
   expect(await submit(await produce({...original,challenge_nonce:base64Encode(crypto.getRandomValues(new Uint8Array(32)))}))).toBeNull();
   wrongAppleBuild=true;expect(await submit(a)).toBeNull();wrongAppleBuild=false;
   active=false;expect(await submit(a)).toBeNull();active=true;
   unclearAfterCommit=true;
   const parallel=await Promise.all([submit(a),submit(b)]);
   expect(parallel.find(p=>p!==null)).toEqual({state:"outcome_unknown",operation_id:original.operation_id});
   unclearAfterCommit=false;
   const [saved]=state.storage.sql.exec<{coordinate:string}>("SELECT coordinate FROM shared_watch_first_recipient_v1_alternative").toArray();
   const statusFrame=enc(["retained",original.operation_id,await sha256Hex(saved.coordinate)]);
   const statusProof=(await sign(machine.privateKey,statusFrame)).toHex(),statusSignal=new AbortController().signal;
   tokenHash="d".repeat(64);
   expect(await candidate.retainedStatus(original.operation_id,(await sign(wrong.privateKey,statusFrame)).toHex(),statusSignal)).toBeNull();
   expect(await candidate.retainedStatus(crypto.randomUUID(),statusProof,statusSignal)).toBeNull();
   statusOverride={hash:await sha256Hex(canonical(["wrong-profile",saved.coordinate]))};
   expect(await candidate.retainedStatus(original.operation_id,statusProof,statusSignal)).toBeNull();
   statusOverride={hash:"0".repeat(64)};
   expect(await candidate.retainedStatus(original.operation_id,statusProof,statusSignal)).toBeNull();
   statusOverride={issuedMs:Date.now()+500};
   expect(await candidate.retainedStatus(original.operation_id,statusProof,statusSignal)).toBeNull();
   const clock=vi.spyOn(Date,"now");
   try{statusOverride={rewind:true};expect(await candidate.retainedStatus(original.operation_id,statusProof,statusSignal)).toBeNull();}
   finally{clock.mockRestore();statusOverride={};}
   const winner=await candidate.retainedStatus(original.operation_id,statusProof,statusSignal);
   tokenHash=original.apns_token_sha256;
   expect(parallel.filter(p=>p!==null)).toHaveLength(1);
   const hashes=await Promise.all([sha256Hex(a.key_id_b64),sha256Hex(b.key_id_b64)]);
   expect(winner).toMatchObject({state:"verified_key_non_delivery",operation_id:original.operation_id,
    apple_key_sha256:expect.stringMatching(new RegExp(hashes.join("|")))});
   const readback=async (token=credential.token,key=machine.privateKey)=>
    candidate.readback(req(token),await machineProof("readback",original.operation_id,key),original.operation_id);
   expect(await readback()).toEqual(winner);
   expect(await readback(other.token)).toBeNull();
   expect(await readback(credential.token,wrong.privateKey)).toBeNull();
   active=false;expect(await readback()).toBeNull();active=true;
   expect(await submit(a)).toBeNull();
   expect(await submit(b)).toBeNull();
   expect(await candidate.challenge(req(),await machineProof("challenge",null))).toBeNull();
   expect(state.storage.sql.exec("SELECT name FROM sqlite_master WHERE name='shared_watch_enrollment_lease_v1'").toArray()).toHaveLength(0);
   expect((await db.prepare("SELECT name FROM sqlite_master WHERE name='registrations'").all()).results).toHaveLength(0);
  }finally{fake.mockRestore();}
 });
});

import {env} from "cloudflare:test";
import {afterEach,beforeAll,expect,it,vi} from "vitest";
import {createProtectedProjectReleaseIntake} from "../src/native-push/project-release-catalog";
import project from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import {dispatchOrdinaryActivityKitRequest} from "../src/live-activity/ordinary-runtime";
import {validatedPrivatePlayback,playbackForBuild,ACTIVITY_PLAYBACK_UPDATE_PATH,ACTIVITY_UPDATE_PATH,activityPlaybackSigningBytes,activityUpdateSigningBytes} from "../src/live-activity/ordinary-update";
import {ACTIVITY_PLAYBACK_SCOPE,ACTIVITY_UPDATE_SCOPE} from "../src/host-wake-receiving/ordinary-distribution";
import {base64Encode,base64Url,sha256Hex} from "../src/crypto";
import {issueInstallToken} from "../src/repositories/installTokens";
import {seal} from "../src/surface-push/crypto";
import {canonical} from "../src/surface-push/wire";
import {activityTargetTokenAAD} from "../src/live-activity/ordinary-target";
import installation from "../migrations/0002_install_tokens.sql?raw";
import distributions from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import pairing from "../migrations/0027_native_paired_transport.sql?raw";
import targets from "../migrations/0028_ordinary_activity_targets.sql?raw";
import predecessorSchema from "../migrations/0050_ordinary_activity_predecessor_retirements.sql?raw";
import updates from "../migrations/0038_ordinary_activity_updates.sql?raw";

beforeAll(async()=>{
 for (const migration of [installation,distributions,pairing,targets,predecessorSchema,updates,project])
  for (const sql of migration.replace(/^--.*$/gm,"").split(";").map(line=>line.trim()).filter(Boolean))
   await env.DB.prepare(sql).run();
});
afterEach(()=>vi.restoreAllMocks());

const sourceHash=async(bytes:ArrayBuffer)=>new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)).toHex();
const keyType={name:"ECDSA",namedCurve:"P-256"};
const signType={name:"ECDSA",hash:"SHA-256"};

it.each([["sandbox",false],["production",false],["sandbox",true],["production",true]] as const)(
 "mints a usable %s challenge only for the exact target and consent (private=%s)",async (realm,isPrivate)=>{
 const path=isPrivate?ACTIVITY_PLAYBACK_UPDATE_PATH:ACTIVITY_UPDATE_PATH;
 const signingBytes=isPrivate?activityPlaybackSigningBytes:activityUpdateSigningBytes;
 const mode=isPrivate?"private":"neutral";
 const playback={item_id:"abcdef012345abcdef012345", title:"Björk – Jóga",artist:"Björk",position_ms:27100,duration_ms:144000,is_playing:true};
 const credential=await issueInstallToken(env.DB,{ha_install_id:"fixture-ha-"+realm+mode});
 const other=await issueInstallToken(env.DB,{ha_install_id:"different-ha-"+realm+mode});
 const [core,role,provider]=await Promise.all([coreKey(),coreKey(),coreKey()]);
 const roleSPKI=await crypto.subtle.exportKey("spki",role.publicKey);
 const coreSPKI=await crypto.subtle.exportKey("spki",core.publicKey);
 const appleDigest=await sourceHash(coreSPKI); // Unique synthetic durable pair marker.

 const operation="fixture-transport";
 const build=realm==="sandbox"?(isPrivate?"40641":"90001"):(isPrivate?"40640":"90002");
 const distribution=realm==="sandbox"?"development":"testflight";
 const entitlement=realm==="sandbox"?"development":"production";
 const receiptJSON=canonical({schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
  signed_bundle_build:build,signed_team_id:"ZEML4LPXH4",candidate_sha:"d".repeat(40),signed_artifact_sha256:"e".repeat(64),signed_executable_sha256:"d".repeat(64),
  distribution,aps_environment_entitlement:entitlement,app_attest_environment_entitlement:entitlement,device_families:[1,2],
  ...(isPrivate ? {activitykit_playback_update_scope:ACTIVITY_PLAYBACK_SCOPE} : {activitykit_update_scope:ACTIVITY_UPDATE_SCOPE})});
 const releaseDigest=await sha256Hex(receiptJSON);
 await env.DB.prepare("INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
  .bind(build,"1","d".repeat(40),"dev.djconnect.ios",build,"ZEML4LPXH4",distribution,realm,"e".repeat(64),releaseDigest,receiptJSON,1,1).run();
 const now=Date.now(), expires=now+50_000;
 const pair={client_type:"ios",apns_environment:realm,pairing_generation:"fixture-paired-generation",core_key_thumbprint:"1".repeat(64)};
 const receipt=canonical({version:1,state:"registered",audience:"djconnect-installation-paired-transport",operation_id:operation,
  install_credential_id:credential.id,ha_install_id:"fixture-ha-"+realm+mode,evidence_expires_at_ms:expires,...pair});
 await env.DB.prepare(`INSERT INTO native_paired_transport_originals(credential_id,credential_hash,ha_install_id,operation_id,
  pairing_generation,pair_binding,original_json,challenge_json,challenge_expires_at_ms,core_public_spki,apple_key_sha256,
  receipt_json,evidence_expires_at_ms,distribution_receipt_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
  .bind(credential.id,credential.tokenHash,"fixture-ha-"+realm+mode,operation,pair.pairing_generation,"c".repeat(64),canonical(pair),
   "{}",expires,base64Encode(coreSPKI),appleDigest,receipt,expires,releaseDigest).run();
 const roleDigest=await sourceHash(roleSPKI);
 await env.DB.prepare("INSERT INTO ordinary_activity_roles VALUES(?,?,?,?,?,?,?)")
  .bind(credential.id,operation,base64Encode(roleSPKI),roleDigest,appleDigest,1,"fixture-role").run();
 const target={activity_id:"fixture.local-activity",operation_id:crypto.randomUUID(),transport_operation_id:operation,
  consent_generation:crypto.randomUUID(),session_binding_sha256:"2".repeat(64),original_authorize_request_sha256:"3".repeat(64),
  role_core_key_thumbprint:roleDigest,platform:"ipados",apns_environment:realm,update_scope:isPrivate?ACTIVITY_PLAYBACK_SCOPE:ACTIVITY_UPDATE_SCOPE,
  presentation_id:isPrivate?"5988C1EC-266A-4435-968C-08E04AE98B7D":"fixture-presentation",
  presentation_generation:isPrivate?"591FE36E-DBD5-44A3-B59D-65D62123EDDD":"fixture-generation",issued_at_ms:now-12000};
 const targetJSON=canonical(target);
 const encryptionKey=base64Encode(new Uint8Array(32).fill(23));
 const sealed=await seal("11".repeat(32),encryptionKey,activityTargetTokenAAD(credential.id,targetJSON));
 await env.DB.prepare("INSERT INTO ordinary_activity_targets VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
  .bind(credential.id,operation,target.activity_id,target.operation_id,target.consent_generation,target.session_binding_sha256,
   "{}",targetJSON,base64Url(canonical({presentationID:target.presentation_id})),releaseDigest,expires,sealed.ciphertext,sealed.nonce).run();
 const scope=realm==="sandbox"?"SANDBOX":"PRODUCTION";
 const wrongScope=realm==="sandbox"?"PRODUCTION":"SANDBOX";
 const pem=base64Encode(await crypto.subtle.exportKey("pkcs8",provider.privateKey));
 const config={...env,NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_ACTIVITYKIT_ENABLED:"1",
  ORDINARY_ACTIVITYKIT_TOKEN_ENCRYPTION_KEY:encryptionKey};
 const providerSlots=(name:string,key:string,serialized=pem)=>({
  [`ORDINARY_ACTIVITYKIT_${name}_APNS_KEY_ID`]:key,
  [`ORDINARY_ACTIVITYKIT_${name}_APNS_PRIVATE_KEY`]:`-----BEGIN PRIVATE KEY-----\n${serialized}\n-----END PRIVATE KEY-----`,
 });
 const api={...config,...providerSlots(scope,"ABCDEFGHIJ"),...providerSlots(wrongScope,"JIHGFEDCBA")};
 const pin=(realm==="sandbox"?"a":"b").repeat(64);
 const selectedApi={...api,PROJECT_RELEASE_CATALOG_AUTHORITY:pin};
 const seed=async(extra:Record<string,unknown>={})=>{
  const profile=realm==="sandbox"?"ios_internal":"ios_testflight", d={
   schema_version:1,kind:"apple_project_push_release_v1",profile,platform:"ipados",bundle_id:"dev.djconnect.ios",team_id:"ZEML4LPXH4",
   build,source_sha:"d".repeat(40),signed_artifact_sha256:"e".repeat(64),signed_executable_sha256:"d".repeat(64),
   artifact_format:realm==="sandbox"?"djconnect-signed-app-tree-v1":"sha256-ipa-v1",distribution,apns_environment:realm,
   app_attest_environment:entitlement,app_attest_signing_shape:entitlement,roles:["ask_dj","live_activity","moments"],
   activitykit_playback_update_scope:ACTIVITY_PLAYBACK_SCOPE,expires_at_ms:expires,...extra,
  };
  const raw=canonical(d),digest=await sha256Hex(raw);
  const publisher={repositoryId:1264041589,workflowPath:".github/workflows/fixture",environment:"fixture",profile} as const;
  const write=createProtectedProjectReleaseIntake(env.DB,publisher,async()=>({...publisher,kind:"verified_apple_project_release_provenance_v1",
   descriptorDigest:digest,sourceSha:d.source_sha,signedArtifactSha256:d.signed_artifact_sha256,signedExecutableSha256:d.signed_executable_sha256,
   extensionExecutableSha256:null,workflowArtifactDigest:"c".repeat(64),runId:"764",runAttempt:"1",artifactId:"921"}),pin);
  return write(raw,Uint8Array.of(71),new AbortController().signal);
 };
 const send=(suffix:string,body:unknown,settings=api,token=credential.token)=>{
  return dispatchOrdinaryActivityKitRequest(new Request("https://api.djconnect.dev"+path+suffix,
   {method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:canonical(body)}),settings)!;
 };
 const countAttempts=()=>env.DB.prepare("SELECT count(*) AS count FROM ordinary_activity_update_attempts WHERE credential_id=?")
  .bind(credential.id).first<number>("count");
 const makeCommand=(revision:number,observed:number)=>({version:1,event:isPrivate?"playback_update":"update",...(isPrivate?{playback}:{}),activity_id:target.activity_id,
  transport_operation_id:operation,registration_operation_id:target.operation_id,consent_generation:target.consent_generation,
  session_binding_sha256:target.session_binding_sha256,original_authorize_request_sha256:target.original_authorize_request_sha256,
  operation_id:crypto.randomUUID(),issued_at_ms:Date.now(),expires_at_ms:Date.now()+12_000,revision,
  source_observed_at_ms:observed,source_expires_at_ms:now+30_000});
 const first=makeCommand(1,now-8000);
 if (isPrivate) {
  first.issued_at_ms=first.source_observed_at_ms;
  first.expires_at_ms=first.issued_at_ms+15_000;
 }
 const providerCalls=vi.spyOn(globalThis,"fetch").mockResolvedValue(new Response(null,{status:200}));
 expect((await send("/challenge",first,{...config,...providerSlots(wrongScope,"JIHGFEDCBA")})).status).toBe(503);
 expect((await send("/challenge",first,{...api,...providerSlots(scope,"ABCDEFGHIJ","AAAA")})).status).toBe(503);
 expect((await send("/challenge",first,api,other.token)).status).toBe(503);
 const replaceJSON=(value:string)=>env.DB.prepare("UPDATE ordinary_host_wake_distributions SET receipt_json=? WHERE signed_receipt_sha256=?")
  .bind(value,releaseDigest).run();
 await replaceJSON(canonical({...JSON.parse(receiptJSON),signed_artifact_sha256:"f".repeat(64)}));
 expect((await send("/challenge",first)).status).toBe(503);
 await replaceJSON(receiptJSON);
 if (isPrivate) {
  await env.DB.prepare("UPDATE ordinary_activity_targets SET original_json=? WHERE credential_id=?")
   .bind(canonical({...target,presentation_generation:"opaque-legacy-generation"}),credential.id).run();
  expect((await send("/challenge",first)).status).toBe(503);
  await env.DB.prepare("UPDATE ordinary_activity_targets SET original_json=? WHERE credential_id=?")
   .bind(targetJSON,credential.id).run();
 }
 expect(await countAttempts()).toBe(0);
 expect(providerCalls).not.toHaveBeenCalled();

 if(isPrivate){
  expect((await send("/challenge",first,selectedApi)).status).toBe(503);
  expect((await send("/challenge",first,{...selectedApi,PROJECT_RELEASE_CATALOG_AUTHORITY:"invalid"})).status).toBe(503);
  await seed({source_sha:"f".repeat(40)});
  expect((await send("/challenge",first,selectedApi)).status).toBe(503);
  await env.DB.prepare("DELETE FROM apple_project_push_releases WHERE authority=?").bind(pin).run();
  const qualified=await seed();
  // A correct role stored for another authority cannot satisfy this runtime.
  expect((await send("/challenge",first,{...selectedApi,PROJECT_RELEASE_CATALOG_AUTHORITY:"c".repeat(64)})).status).toBe(503);
  expect(qualified.descriptorDigest).toMatch(/^[a-f0-9]{64}$/);
  expect(await countAttempts()).toBe(0);
 }
 async function proof(command:ReturnType<typeof makeCommand>) {
  const challenge=await send("/challenge",command,selectedApi);
  expect(challenge.status).toBe(200);
  const witness=await challenge.json<{challenge_id:string}>();
  return {version:1,request:command,challenge_id:witness.challenge_id,
   role_core_signature_b64url:base64Url(await crypto.subtle.sign(signType,role.privateKey,signingBytes(witness,command)))};
 }
 const firstProof=await proof(first);
 const sameSecond={...first,revision:2,operation_id:crypto.randomUUID()};
 const racingProof=await proof(sameSecond);
 expect((await send("",firstProof,{...config,...providerSlots(wrongScope,"JIHGFEDCBA")})).status).toBe(503);
 expect(providerCalls).not.toHaveBeenCalled();
 expect((await send("",firstProof,selectedApi)).status).toBe(200);
 for (const response of [
  await send("/challenge",{...sameSecond,operation_id:crypto.randomUUID()},selectedApi),
  await send("",racingProof,selectedApi),
 ]) {
  expect(response.status).toBe(409);
  expect(await response.json()).toEqual({error:"live_activity_update_backpressure",retry_after_ms:1});
 }
 const replay=await send("/challenge",{...first,operation_id:crypto.randomUUID()},selectedApi);
 expect(replay.status).toBe(409);
 expect(await replay.json()).toEqual({error:"live_activity_update_superseded"});
 expect(providerCalls).toHaveBeenCalledTimes(1);

 const second=makeCommand(2,isPrivate?first.source_observed_at_ms:now-4500);
 if(isPrivate) {
  Object.assign(second,{playback:{...playback,mood:"energy"}});
  second.issued_at_ms=now-4000;
  second.expires_at_ms=second.issued_at_ms+12000;
 }
 expect((await send("",await proof(second),selectedApi)).status).toBe(200);
 expect(providerCalls).toHaveBeenCalledTimes(2);
 for (const [url,init] of providerCalls.mock.calls) {
  expect(String(url)).toBe(realm==="sandbox"?"https://api.sandbox.push.apple.com/3/device/"+"11".repeat(32):
   "https://api.push.apple.com/3/device/"+"11".repeat(32));
  expect(new Headers(init!.headers).get("apns-push-type")).toBe("liveactivity");
  const packet=JSON.parse(String(init!.body));
  expect(packet.aps.event).toBe("update");
  if (isPrivate) {
   const state=packet.aps["content-state"];
   expect(state.playback).toEqual(state.revision===2 ? {...playback,mood:"energy"} : playback);
   expect(state.source_observed_at_ms).toBe(first.source_observed_at_ms);
   expect(state.source_expires_at_ms).toBe(first.source_expires_at_ms);
   if (build==="40641") expect(state.activity_update_timestamp).toBe(packet.aps.timestamp);
   else expect(state).not.toHaveProperty("activity_update_timestamp");
   if(state.revision===2) expect(packet.aps.timestamp).toBe(Math.floor(second.issued_at_ms/1000));
  }
  else expect(Object.keys(packet.aps["content-state"]).sort()).toEqual(["expiresAt","observedAt"]);
 }
 const third=await proof(makeCommand(3,now-2000));
 if(isPrivate){
  // Revocation after a real challenge blocks dispatch and never opens APNs.
  await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)").bind(pin).run();
  expect((await send("",third,selectedApi)).status).toBe(503);
  expect(providerCalls).toHaveBeenCalledTimes(2);
  await env.DB.prepare("DELETE FROM apple_project_push_release_revoked_authorities WHERE authority=?").bind(pin).run();
 }
 await replaceJSON(canonical({...JSON.parse(receiptJSON),signed_artifact_sha256:"f".repeat(64)}));
 expect((await send("",third)).status).toBe(503);
 await replaceJSON(receiptJSON);
 expect(providerCalls).toHaveBeenCalledTimes(2);
 await env.DB.prepare("INSERT INTO ordinary_activity_consent_withdrawals VALUES(?,?,?)")
  .bind(credential.id,operation,target.consent_generation).run();
 expect((await send("",third)).status).toBe(503);
 expect(providerCalls).toHaveBeenCalledTimes(2);

 await env.DB.prepare("DELETE FROM ordinary_activity_consent_withdrawals WHERE credential_id=? AND transport_operation_id=? AND consent_generation=?")
  .bind(credential.id,operation,target.consent_generation).run();
 providerCalls.mockResolvedValueOnce(Response.json({reason:"BadDeviceToken",ignored:"untrusted provider text"},{status:400}));
 const rejected=await send("",third,selectedApi);
 expect(rejected.status).toBe(200);
 expect(await rejected.json()).toEqual({
  version:1,state:"provider_rejected",operation_id:third.request.operation_id,provider_status:400,
 });
 expect(providerCalls).toHaveBeenCalledTimes(3);
 expect(await env.DB.prepare("SELECT token_nonce,token_ciphertext,registration_operation_id FROM ordinary_activity_targets WHERE credential_id=?").bind(credential.id).first()).toEqual({
  token_nonce:"",token_ciphertext:"",registration_operation_id:target.operation_id,
 });
 expect((await send("",third,selectedApi)).status).toBe(503);
 expect(providerCalls).toHaveBeenCalledTimes(3);
});

function coreKey() {
 return crypto.subtle.generateKey(keyType,true,["sign","verify"]);
}

it("limits mood to confirmed values and compatible activity decoders",()=>{
 const base={item_id:"abcdef012345abcdef012345",title:"Track",artist:"Artist",position_ms:10,duration_ms:300,is_playing:true};
 for(const mood of ["chill","groove","energy","party"]){
  const valid=validatedPrivatePlayback({...base,mood});
  expect(playbackForBuild(valid,"40628")).toEqual(base);
  expect(playbackForBuild(valid,"40629")).toEqual({...base,mood});
 }
 for(const mood of [null,1,"brand","",{},false]) expect(()=>validatedPrivatePlayback({...base,mood})).toThrow();
 expect(()=>validatedPrivatePlayback({...base,mood:"chill",other:true})).toThrow();
});

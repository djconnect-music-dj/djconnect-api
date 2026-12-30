import projectSchema from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import cbor from "cbor";
import * as pki from "pkijs";
import {createExecutionContext,env} from "cloudflare:test";
import {afterEach,beforeAll,expect,it,vi} from "vitest";
import worker from "../src/index";
import {ACTIVITY_READINESS_PATH} from "../src/live-activity/ordinary-runtime";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import distributionSchema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import pairSchema from "../migrations/0027_native_paired_transport.sql?raw";
import targetSchema from "../migrations/0028_ordinary_activity_targets.sql?raw";
import predecessorSchema from "../migrations/0050_ordinary_activity_predecessor_retirements.sql?raw";
import updateSchema from "../migrations/0038_ordinary_activity_updates.sql?raw";
import {ACTIVITY_PLAYBACK_SCOPE,ACTIVITY_UPDATE_SCOPE} from "../src/host-wake-receiving/ordinary-distribution";
import {ACTIVITY_PLAYBACK_UPDATE_PATH,ACTIVITY_UPDATE_PATH,activityPlaybackSigningBytes,activityUpdateSigningBytes} from "../src/live-activity/ordinary-update";
import {base64Encode,base64Url,sha256Hex} from "../src/crypto";
import {issueInstallToken} from "../src/repositories/installTokens";
import {unseal} from "../src/surface-push/crypto";
import {canonical} from "../src/surface-push/wire";
import {ACTIVITY_END_PATH,ACTIVITY_PREDECESSOR_PATH,activityEndSigningBytes,activityPredecessorSigningBytes,activityWithdrawalSigningBytes} from "../src/live-activity/ordinary-end";
import {activityTargetTokenAAD} from "../src/live-activity/ordinary-target";
import {ACTIVITY_TARGET_PREFIX,ACTIVITY_ROLE,activityTargetFirstWithdrawalSigningBytes,activityTargetSigningBytes,type ActivityTargetChallenge,
 type ActivityTargetOriginal} from "../src/live-activity/ordinary-target-wire";

afterEach(()=>vi.restoreAllMocks());

const signing = {name:"ECDSA",hash:"SHA-256"};
const keyType = {name:"ECDSA",namedCurve:"P-256"};
const issueKey = ()=>crypto.subtle.generateKey(keyType,true,["sign","verify"]);
const digest = async (value:Uint8Array<ArrayBuffer>|ArrayBuffer)=>new Uint8Array(await crypto.subtle.digest("SHA-256",value));
const spki = async (key:CryptoKey)=>base64Encode(await crypto.subtle.exportKey("spki",key));
const keyID = async (key:CryptoKey)=>base64Encode(await digest(await crypto.subtle.exportKey("raw",key)));

async function assertion(key:CryptoKey,transcript:Uint8Array<ArrayBuffer>,counter:number,build:string,category:number) {
 const props = cbor.encode(new Map<string,unknown>([["apple_bundle_version_01",build],
  ["apple_validation_category_01",Buffer.from([category,0,0,0])]]));
 const auth = new Uint8Array(37+props.length);
 auth.set(await digest(new TextEncoder().encode("ZEML4LPXH4.dev.djconnect.ios")));
 auth[32]=0xc0;
 new DataView(auth.buffer).setUint32(33,counter,false);
 auth.set(props,37);
 const combined=new Uint8Array(auth.length+32);
 combined.set(auth);
 combined.set(await digest(transcript),auth.length);
 const sig=await crypto.subtle.sign(signing,key,await digest(combined));
 return base64Encode(cbor.encode(new Map([["signature",Buffer.from(pki.createCMSECDSASignature(sig))],
  ["authenticatorData",Buffer.from(auth)]])));
}

beforeAll(async ()=>{
 for (const sql of [installSchema,pairSchema,distributionSchema,targetSchema,predecessorSchema,updateSchema,projectSchema])
  for (const statement of sql.replace(/^--.*$/gm,"").split(";").map(value=>value.trim()).filter(Boolean))
   await env.DB.prepare(statement).run();
});
it.each([["sandbox","register"],["production","register"],["sandbox","before"],["production","race"],["sandbox","update"],["production","update"],["sandbox","playback"],["production","playback"],["sandbox","project"],["sandbox","recovery"]] as const)(
 "validates the ordinary Activity target in %s with initial consent case %s", async (environment,mode)=>{
 const entitlement = environment==="sandbox" ? "development" : "production";
 const distribution = environment==="sandbox" ? "development" : "testflight";
 const projectMode=mode==="project";
 const authority="a".repeat(64);
 const playbackMode=mode==="playback" || projectMode;
 const hasUpdates=playbackMode || mode==="update";
 const scope=playbackMode ? ACTIVITY_PLAYBACK_SCOPE : ACTIVITY_UPDATE_SCOPE;
 const path=playbackMode ? ACTIVITY_PLAYBACK_UPDATE_PATH : ACTIVITY_UPDATE_PATH;
 const signingBytes=playbackMode ? activityPlaybackSigningBytes : activityUpdateSigningBytes;
 const [firstBuild,nextBuild] = projectMode ? ["94001","94002"] : playbackMode ? ["93001","93002"] : mode==="update" ? ["92001","92002"] : ["91001","91002"];
 const [core,role,apple] = await Promise.all([issueKey(),issueKey(),issueKey()]);
 const credential=await issueInstallToken(env.DB,{ha_install_id:"selected-ha"});
 const pair = {owner_binding:"a".repeat(64),device_binding:"b".repeat(64),client_type:"ios",apns_environment:environment,
  pairing_generation:"stable-paired-generation",core_key_thumbprint:(await digest(await crypto.subtle.exportKey("spki",core.publicKey))).toHex()};
 const transport="selected-transport";
 const evidenceExpires=Date.now()+60_000;
 const receipt={version:1,state:"registered",audience:"djconnect-installation-paired-transport",operation_id:transport,
  install_credential_id:credential.id,ha_install_id:"selected-ha",evidence_expires_at_ms:evidenceExpires,...pair};
 const appleID=await keyID(apple.publicKey);
 await env.DB.prepare(`INSERT INTO native_paired_transport_originals(credential_id,credential_hash,ha_install_id,operation_id,
  pairing_generation,pair_binding,original_json,challenge_json,challenge_expires_at_ms,core_public_spki,apple_key_sha256,
  receipt_json,evidence_expires_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
  .bind(credential.id,credential.tokenHash,"selected-ha",transport,pair.pairing_generation,"c".repeat(64),canonical(pair),
   "{}",evidenceExpires,await spki(core.publicKey),await sha256Hex(appleID),canonical(receipt),evidenceExpires).run();
 for (const build of [firstBuild,nextBuild]) {
  if (projectMode) {
   const d={schema_version:1,kind:"apple_project_push_release_v1",profile:"ios_internal",platform:"ipados",
    bundle_id:"dev.djconnect.ios",team_id:"ZEML4LPXH4",build,source_sha:"d".repeat(40),
    signed_artifact_sha256:"e".repeat(64),signed_executable_sha256:"f".repeat(64),artifact_format:"djconnect-signed-app-tree-v1",
    distribution:"development",apns_environment:"sandbox",app_attest_environment:"development",
    app_attest_signing_shape:"development",roles:["ask_dj","live_activity","moments"],
    expires_at_ms:evidenceExpires,activitykit_playback_update_scope:ACTIVITY_PLAYBACK_SCOPE};
   const raw=canonical(d),releaseDigest=await sha256Hex(raw);
   await env.DB.prepare(`INSERT INTO apple_project_push_releases
    (authority,family,descriptor_digest,profile,platform,bundle,build,source,artifact,executable,expires_at,descriptor,provenance_digest)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .bind(authority,releaseDigest,releaseDigest,d.profile,d.platform,d.bundle_id,build,d.source_sha,d.signed_artifact_sha256,
     d.signed_executable_sha256,d.expires_at_ms,raw,"1".repeat(64)).run();
   if (build===firstBuild) await env.DB.prepare("UPDATE native_paired_transport_originals SET distribution_receipt_sha256=? WHERE credential_id=?")
    .bind(releaseDigest,credential.id).run();
   continue;
  }
  const evidence={schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
   signed_bundle_build:build,signed_team_id:"ZEML4LPXH4",candidate_sha:"d".repeat(40),signed_artifact_sha256:"e".repeat(64),
   distribution,aps_environment_entitlement:entitlement,app_attest_environment_entitlement:entitlement,device_families:[1,2],
   ...(playbackMode ? {activitykit_playback_update_scope:ACTIVITY_PLAYBACK_SCOPE} : mode==="update" ? {activitykit_update_scope:ACTIVITY_UPDATE_SCOPE} : {})};
  const body=canonical(evidence);
  await env.DB.prepare("INSERT OR IGNORE INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
   .bind((environment==="sandbox"?"1":"2")+build,"1",evidence.candidate_sha,evidence.signed_bundle_id,build,evidence.signed_team_id,evidence.distribution,
    environment,evidence.signed_artifact_sha256,await sha256Hex(body),body,1,1).run();
  if (build===firstBuild) await env.DB.prepare("UPDATE native_paired_transport_originals SET distribution_receipt_sha256=? WHERE credential_id=?")
   .bind(await sha256Hex(body),credential.id).run();
 }
 const presentationID=playbackMode?"5988C1EC-266A-4435-968C-08E04AE98B7D":"actual-local-presentation";
 const generation=playbackMode?"591FE36E-DBD5-44A3-B59D-65D62123EDDD":"presentation-gen";
 const attributes=new TextEncoder().encode(canonical({presentationID}));
 const now=Date.now();
 const original:ActivityTargetOriginal={version:1,token_role:ACTIVITY_ROLE,transport_operation_id:transport,
  operation_id:crypto.randomUUID(),role_core_key_thumbprint:(await digest(await crypto.subtle.exportKey("spki",role.publicKey))).toHex(),
  platform:"ipados",apns_environment:environment,owner_binding_sha256:pair.owner_binding,device_binding_sha256:pair.device_binding,
  source_binding_sha256:"1".repeat(64),session_binding_sha256:"2".repeat(64),consent_generation:crypto.randomUUID(),
  original_authorize_request_sha256:"3".repeat(64),activity_id:"actual-ActivityKit.id",presentation_id:presentationID,
  presentation_generation:generation,attributes_utf8_sha256:(await digest(attributes)).toHex(),
  native_token_sha256:(await digest(new Uint8Array(32).fill(17))).toHex(),expected_registration_operation_id:null,
  issued_at_ms:hasUpdates?now-6500:now,expires_at_ms:hasUpdates?now+8000:now+10_000,original_activity_expires_at_ms:now+50_000,
  ...(hasUpdates ? {update_scope:scope} : {})};
 const encryption=base64Encode(new Uint8Array(32).fill(23));
 const provider=await issueKey();
 const encodedProvider=base64Encode(await crypto.subtle.exportKey("pkcs8",provider.privateKey));
 const selectedRealm=environment==="sandbox"?"SANDBOX":"PRODUCTION";
 const credentials={
  [`ORDINARY_ACTIVITYKIT_${selectedRealm}_APNS_KEY_ID`]:"ABCDEFGHIJ",
  [`ORDINARY_ACTIVITYKIT_${selectedRealm}_APNS_PRIVATE_KEY`]:`-----BEGIN PRIVATE KEY-----\n${encodedProvider}\n-----END PRIVATE KEY-----`,
 };
 const api={...env,NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_ACTIVITYKIT_ENABLED:"1",
  ORDINARY_ACTIVITYKIT_TOKEN_ENCRYPTION_KEY:encryption,...credentials,
  ...(projectMode?{PROJECT_RELEASE_CATALOG_AUTHORITY:authority}:{})};
 const send=(route:string,input:unknown,bindings:Env=api)=>worker.fetch(new Request("https://api.djconnect.dev"+ACTIVITY_TARGET_PREFIX+route,
  {method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},body:canonical(input)}),
  bindings,createExecutionContext());
 const readiness=(bindings:Env=api,operation=transport,realm=environment)=>worker.fetch(new Request("https://api.djconnect.dev"+
  ACTIVITY_READINESS_PATH+`?platform=ipados&apns_environment=${realm}&transport_operation_id=${operation}`,
  {headers:{authorization:"Bearer "+credential.token}}),bindings,createExecutionContext());
 expect((await readiness(env)).status).toBe(503);
 expect((await readiness(api,"other-operation")).status).toBe(503);
 expect((await readiness(api,transport,environment==="sandbox"?"production":"sandbox")).status).toBe(503);
 const retirePairedRelease=(retired:boolean)=>projectMode
  ? env.DB.prepare("UPDATE apple_project_push_releases SET retired=? WHERE authority=? AND build=?")
   .bind(retired?1:0,authority,firstBuild).run()
  : env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=? WHERE apns_environment=? AND build=?")
   .bind(retired?1:0,environment,firstBuild).run();
 await retirePairedRelease(true);
 expect((await readiness()).status).toBe(503);
 expect((await send("challenge",original))?.status).toBe(503);
 await retirePairedRelease(false);
 const ready=await readiness();
 expect(ready.status).toBe(200);
 expect(ready.headers.get("cache-control")).toBe("no-store");
 expect(await ready.json()).toEqual({version:1,ready:true,installation_id:"selected-ha",platform:"ipados",apns_environment:environment,
  token_role:ACTIVITY_ROLE,terminal_end_only:true});
 async function makeProof(source:ActivityTargetOriginal,counter:number,build:string,token:string,first:boolean,nativeAttributes=attributes) {
  const res=(await send("challenge",source))!;
  expect(res.status).toBe(200);
  const challenge=await res.json<ActivityTargetChallenge>();
  expect(challenge.first_role).toBe(first);
  const data=activityTargetSigningBytes(challenge,source,"activity_role_and_device");
  return {version:1,challenge_id:challenge.challenge_id,original:source,role_core_public_key_spki_b64:await spki(role.publicKey),
   role_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,role.privateKey,data)),
   apple_proof:{key_id_b64:appleID,public_key_spki_b64:await spki(apple.publicKey),assertion_b64:await assertion(apple.privateKey,data,counter,build,environment==="sandbox"?3:2),
    bundle_version:build},attributes_utf8_b64u:base64Url(nativeAttributes.buffer),apns_token:token,...(first?{
    neutral_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,core.privateKey,
     activityTargetSigningBytes(challenge,source,"first_role_transport_possession")))}:{})};
 }
 const withoutProvider={...env,NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_ACTIVITYKIT_ENABLED:"1",
  ORDINARY_ACTIVITYKIT_TOKEN_ENCRYPTION_KEY:encryption};
 expect((await readiness(withoutProvider)).status).toBe(503);
 expect((await send("challenge",original,withoutProvider)).status).toBe(503);
 expect((await send("challenge",{...original,token_role:"host_app_wake"}))?.status).toBe(503);
 expect((await send("challenge",{...original,owner_binding_sha256:"9".repeat(64)}))?.status).toBe(503);
 if (playbackMode) {
  expect((await send("challenge",{...original,presentation_id:"not-a-native-uuid"})).status).toBe(503);
  expect((await send("challenge",{...original,presentation_generation:"not-a-native-uuid"})).status).toBe(503);
 }
 const first=await makeProof(original,1,firstBuild,"11".repeat(32),true);
 if (mode==="before" || mode==="race") {
  const retained=(await env.DB.prepare("SELECT challenge_json FROM ordinary_activity_target_attempts WHERE credential_id=? AND operation_id=?")
   .bind(credential.id,original.operation_id).first<{challenge_json:string}>())!;
  const challenge=JSON.parse(retained.challenge_json) as ActivityTargetChallenge;
  const withdrawal={version:1,original,challenge_id:challenge.challenge_id,role_core_public_key_spki_b64:await spki(role.publicKey),
   role_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,role.privateKey,
    activityTargetFirstWithdrawalSigningBytes(challenge,original,"candidate_role"))),
   neutral_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,core.privateKey,
    activityTargetFirstWithdrawalSigningBytes(challenge,original,"paired_transport")))};
  expect((await send("withdraw-first",{...withdrawal,role_core_signature_b64url:first.role_core_signature_b64url},withoutProvider))?.status).toBe(503);
  expect((await send("withdraw-first",{...withdrawal,challenge_id:crypto.randomUUID()},withoutProvider))?.status).toBe(503);
  const providerCalls=vi.spyOn(globalThis,"fetch").mockRejectedValue(new Error("a negative path must not use a provider"));
  const off=()=>send("withdraw-first",withdrawal,withoutProvider);
  let withdrew:Response, confirmed:Response;
  if(mode==="before") {
   withdrew=await off();
   confirmed=await send("confirm",first);
  } else [withdrew,confirmed]=await Promise.all([off(),send("confirm",first)]);
  expect(withdrew.status).toBe(200);
  expect(await withdrew.json()).toEqual({version:1,state:"withdrawn",consent_generation:original.consent_generation});
  expect(await env.DB.prepare("SELECT count(*) AS n FROM ordinary_activity_targets WHERE credential_id=?")
   .bind(credential.id).first()).toEqual({n:0});
  expect(await env.DB.prepare("SELECT count(*) AS n FROM ordinary_activity_roles WHERE credential_id=?")
   .bind(credential.id).first()).toEqual({n:confirmed.status===200?1:0});
  if(mode==="before") expect(confirmed.status).toBe(503);
  expect((await send("confirm",first)).status).toBe(503);
  expect((await send("challenge",{...original,operation_id:crypto.randomUUID()})).status).toBe(503);
  expect(providerCalls).not.toHaveBeenCalled();
  return;
 }
 expect((await send("confirm",{...first,neutral_core_signature_b64url:first.role_core_signature_b64url}))?.status).toBe(503);
 expect((await send("confirm",{...first,apns_token:"22".repeat(32)}))?.status).toBe(503);
 const absentRelease = await makeProof({...original,operation_id:crypto.randomUUID()},1,"91999","11".repeat(32),true);
 expect((await send("confirm",absentRelease))?.status).toBe(503);
 const registered=(await Promise.all([send("confirm",first),send("confirm",first)])).map(result=>result?.status);
 expect(registered.sort()).toEqual([200,503]);

 const rotated:ActivityTargetOriginal={...original,operation_id:crypto.randomUUID(),expected_registration_operation_id:original.operation_id,
  native_token_sha256:(await digest(new Uint8Array(32).fill(34))).toHex()};
 if(projectMode) {
  // A definitive provider rejection preserves only the successor coordinate.
  await env.DB.prepare("UPDATE ordinary_activity_targets SET token_nonce='',token_ciphertext='' WHERE credential_id=?").bind(credential.id).run();
  expect((await send("challenge",{...rotated,expected_registration_operation_id:crypto.randomUUID()}))?.status).toBe(503);
  expect((await send("challenge",{...rotated,consent_generation:crypto.randomUUID()}))?.status).toBe(503);
 }
 const update=await makeProof(rotated,2,nextBuild,"22".repeat(32),false);
 const success=(await send("confirm",update))!;
 expect(success.status).toBe(200);
 const targetReceipt=await success.json<Record<string,unknown>>();
 expect(targetReceipt).toMatchObject({state:"registered",token_role:ACTIVITY_ROLE,activity_id:original.activity_id,
  registration_operation_id:rotated.operation_id,expires_at_ms:original.original_activity_expires_at_ms});
 expect((await send("confirm",update))?.status).toBe(503);
 if (mode==="recovery") {
  const replacementAttempt=await makeProof({...rotated,operation_id:crypto.randomUUID(),
   expected_registration_operation_id:rotated.operation_id},3,nextBuild,"22".repeat(32),false);
  const now=Date.now();
  const fence={version:1,transport_operation_id:transport,consent_generation:original.consent_generation,
   session_binding_sha256:original.session_binding_sha256,
   predecessor_authorize_request_sha256:original.original_authorize_request_sha256,
   operation_id:crypto.randomUUID(),issued_at_ms:now,expires_at_ms:now+12_000};
  const close=async (key:CryptoKey=core.privateKey,value=fence)=>worker.fetch(new Request(
   "https://api.djconnect.dev"+ACTIVITY_PREDECESSOR_PATH,{method:"POST",
    headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},body:canonical({version:1,
     request:value,neutral_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,key,activityPredecessorSigningBytes(value)))})}),
   api,createExecutionContext());
  expect((await close(role.privateKey)).status).toBe(503);
  const inFlight=crypto.randomUUID();
  await env.DB.prepare(`INSERT INTO ordinary_activity_end_attempts
   (credential_id,transport_operation_id,activity_id,operation_id,request_json,challenge_json,deadline_ms,state)
   VALUES(?,?,?,?,?,?,?,'dispatch_started')`).bind(credential.id,transport,original.activity_id,inFlight,"{}","{}",now+10_000).run();
  expect((await close()).status).toBe(503);
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_activity_targets WHERE credential_id=?").bind(credential.id).first()).toEqual({n:1});
  await env.DB.prepare("UPDATE ordinary_activity_end_attempts SET state='provider_accepted' WHERE operation_id=?").bind(inFlight).run();
  const retired=await close();
  expect(retired.status).toBe(200);
  expect(await retired.json()).toMatchObject({state:"predecessor_retired",operation_id:fence.operation_id});
  expect((await close()).status).toBe(200);
  // A new positive choice may confirm the same negative fence without reopening it.
  expect((await close(core.privateKey,{...fence,consent_generation:crypto.randomUUID()})).status).toBe(200);
  expect((await close(core.privateKey,{...fence,operation_id:crypto.randomUUID()})).status).toBe(503);
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_activity_targets WHERE credential_id=?").bind(credential.id).first()).toEqual({n:0});
  expect((await send("confirm",replacementAttempt))?.status).toBe(503);
  expect((await send("challenge",{...original,operation_id:crypto.randomUUID()}))?.status).toBe(503);
  expect((await send("challenge",{...original,operation_id:crypto.randomUUID(),
   original_authorize_request_sha256:"9".repeat(64),activity_id:"successor-activity"}))?.status).toBe(200);
  return;
 }
 if (hasUpdates) expect(targetReceipt.update_scope).toBe(scope);
 else {
  expect(Object.hasOwn(targetReceipt,"update_scope")).toBe(false);
  const local=new TextEncoder().encode('{"presentationID":"no-release-scope"}');
  const ungranted=await makeProof({...rotated,activity_id:"outside-grant",presentation_id:"no-release-scope",
   presentation_generation:"grant-not-in-release",attributes_utf8_sha256:(await digest(local)).toHex(),
   update_scope:ACTIVITY_UPDATE_SCOPE,operation_id:crypto.randomUUID(),expected_registration_operation_id:null},
   3,nextBuild,"22".repeat(32),false,local);
  expect((await send("confirm",ungranted))?.status).toBe(503);
 }
 const row=(await env.DB.prepare("SELECT original_json,token_ciphertext,token_nonce FROM ordinary_activity_targets WHERE credential_id=?").bind(credential.id)
  .first<{original_json:string;token_ciphertext:string;token_nonce:string}>())!;
 expect(row.token_ciphertext).not.toContain("22".repeat(32));
 expect(await unseal(row.token_ciphertext,row.token_nonce,encryption,activityTargetTokenAAD(credential.id,row.original_json))).toBe("22".repeat(32));
 expect(await env.DB.prepare("SELECT apple_counter FROM ordinary_activity_roles WHERE credential_id=?").bind(credential.id).first()).toEqual({apple_counter:2});
 const deliveries:{url:string;init:RequestInit}[]=[];
 const providerMock=vi.spyOn(globalThis,"fetch").mockImplementation(async (url,init)=>{
  deliveries.push({url:String(url),init:init!});
  return new Response(null,{status:200});
 });
 const dispatch=(route:string,input:unknown)=>worker.fetch(new Request("https://api.djconnect.dev"+ACTIVITY_END_PATH+route,
  {method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},body:canonical(input)}),api,createExecutionContext());
 const issued=Date.now();
 const command={version:1,event:"end",transport_operation_id:transport,activity_id:original.activity_id,
  registration_operation_id:rotated.operation_id,operation_id:crypto.randomUUID(),session_binding_sha256:original.session_binding_sha256,
  consent_generation:original.consent_generation,original_authorize_request_sha256:original.original_authorize_request_sha256,
  issued_at_ms:issued,expires_at_ms:issued+12_000};
 expect((await dispatch("/challenge",{...command,event:"update"}))?.status).toBe(503);
 expect((await dispatch("/challenge",{...command,registration_operation_id:original.operation_id}))?.status).toBe(503);
 const nonce=(await dispatch("/challenge",command))!;
 expect(nonce.status).toBe(200);
 const challenge=await nonce.json<{challenge_id:string}>();
 const transcript=activityEndSigningBytes(challenge,command);
 const request={version:1,request:command,challenge_id:challenge.challenge_id,role_core_signature_b64url:base64Url(
  await crypto.subtle.sign(signing,role.privateKey,transcript))};
 expect((await dispatch("",{...request,role_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,core.privateKey,transcript))}))?.status).toBe(503);

 await retirePairedRelease(true);
 expect((await dispatch("",request))?.status).toBe(503);
 expect(deliveries).toHaveLength(0);
 await retirePairedRelease(false);

 let permitted = request;
 if (environment==="production") {
  const close={version:1,transport_operation_id:transport,operation_id:crypto.randomUUID(),consent_generation:original.consent_generation,
   issued_at_ms:issued,expires_at_ms:issued+12_000};
  const withdrawn=(await dispatch("/withdraw",{version:1,request:close,role_core_signature_b64url:base64Url(
   await crypto.subtle.sign(signing,role.privateKey,activityWithdrawalSigningBytes(close)))}))!;
  expect(withdrawn.status).toBe(200);
  expect((await dispatch("",request))?.status).toBe(503);
  expect((await send("challenge",{...original,operation_id:crypto.randomUUID()}))?.status).toBe(503);
  expect(deliveries).toHaveLength(0);
  const recreatedID=playbackMode?"16DB60D0-52F2-498E-A8B4-D1948879C611":"new-local-presentation";
  const recreatedGen=playbackMode?"88A23070-1D78-493D-ADB8-D0B9DA593317":"new-presentation-gen";
  const recreatedAttributes=new TextEncoder().encode(canonical({presentationID:recreatedID}));
  const recreated={...original,operation_id:crypto.randomUUID(),consent_generation:crypto.randomUUID(),activity_id:"new-ActivityKit.id",
   presentation_id:recreatedID,presentation_generation:recreatedGen,native_token_sha256:rotated.native_token_sha256,
   attributes_utf8_sha256:(await digest(recreatedAttributes)).toHex()};
  const newRegistration=await makeProof(recreated,3,nextBuild,"22".repeat(32),false,recreatedAttributes);
  expect((await send("confirm",newRegistration))?.status).toBe(200);
  const newEnd={...command,activity_id:recreated.activity_id,registration_operation_id:recreated.operation_id,
   consent_generation:recreated.consent_generation,operation_id:crypto.randomUUID()};
  const newNonce=(await dispatch("/challenge",newEnd))!;
  expect(newNonce.status).toBe(200);
  const newChallenge=await newNonce.json<{challenge_id:string}>();
  permitted={version:1,request:newEnd,challenge_id:newChallenge.challenge_id,role_core_signature_b64url:base64Url(
   await crypto.subtle.sign(signing,role.privateKey,activityEndSigningBytes(newChallenge,newEnd)))};
 }
 const updateSend=(route:string,input:unknown,targetPath=path,token=credential.token)=>worker.fetch(new Request("https://api.djconnect.dev"+targetPath+route,
  {method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:canonical(input)}),api,createExecutionContext());
 const current=Date.now();
 const playback={item_id:"abcdef012345abcdef012345", title:"Authorized Test Track",artist:"Authorized Test Artist",position_ms:27100,duration_ms:144000,is_playing:true};
 const updateCommand={...permitted.request,event:playbackMode?"playback_update":"update",...(playbackMode ? {playback} : {}),operation_id:crypto.randomUUID(),revision:1,issued_at_ms:current-2000,expires_at_ms:current+12_000,
  source_observed_at_ms:Math.floor(current/1000)*1000-5000,source_expires_at_ms:current+30_000};
 let earlyEnd:ReturnType<typeof dispatch>|undefined;
 if (!hasUpdates) {
  expect((await updateSend("/challenge",updateCommand))?.status).toBe(503);
  expect((await updateSend("/challenge",{...updateCommand,event:"playback_update",playback},ACTIVITY_PLAYBACK_UPDATE_PATH))?.status).toBe(503);
 } else {
  for (const bad of [{event:"start"},{activity_id:"another-activity"},{registration_operation_id:original.operation_id},
   {consent_generation:crypto.randomUUID()},{session_binding_sha256:"9".repeat(64)},{now_playing:"never sent"},
   {source_expires_at_ms:current}]) expect((await updateSend("/challenge",{...updateCommand,...bad}))?.status).toBe(503);
  const wrongPath=playbackMode ? ACTIVITY_UPDATE_PATH : ACTIVITY_PLAYBACK_UPDATE_PATH;
  const {playback:_noPrivateContent,...neutral}=updateCommand;
  const wrongBody=playbackMode ? {...neutral,event:"update"} : {...neutral,event:"playback_update",playback};
  expect((await updateSend("/challenge",wrongBody,wrongPath))?.status).toBe(503);
  const other=await issueInstallToken(env.DB,{ha_install_id:"different-owning-ha"});
  expect((await updateSend("/challenge",updateCommand,path,other.token))?.status).toBe(503);
  if (playbackMode) {
   for (const bad of [{artwork_url:"https://cdn.invalid/cover"}, {album:"Not admitted"}, {duration_ms:0}, {position_ms:144001},
     {title:"Invalid\nScreen"}, {artist:"a".repeat(257)}, {item_id:"spotify:track:raw-identifier"}]) {
    expect((await updateSend("/challenge",{...updateCommand,playback:{...playback,...bad}}))?.status).toBe(503);
   }
  }
  const proof=async(command:typeof updateCommand)=>{
   const nonce=(await updateSend("/challenge",command))!;
   expect(nonce.status).toBe(200);
   const witness=await nonce.json<{challenge_id:string}>();
   return {witness,value:{version:1,request:command,challenge_id:witness.challenge_id,role_core_signature_b64url:base64Url(
    await crypto.subtle.sign(signing,role.privateKey,signingBytes(witness,command)))}};
  };
  const authorized=await proof(updateCommand);
  if (playbackMode) {
   const stored=await env.DB.prepare("SELECT request_json,challenge_json FROM ordinary_activity_update_attempts WHERE credential_id=? AND operation_id=?")
    .bind(credential.id,updateCommand.operation_id).first<{request_json:string,challenge_json:string}>();
   expect(stored?.request_json).toBe(await sha256Hex(canonical(updateCommand)));
   expect(JSON.stringify(stored)).not.toContain(playback.title);
   const wrongSignature=base64Url(await crypto.subtle.sign(signing,role.privateKey,activityUpdateSigningBytes(authorized.witness,updateCommand)));
   expect((await updateSend("",{...authorized.value,role_core_signature_b64url:wrongSignature}))?.status).toBe(503);
   expect((await updateSend("",{...authorized.value,request:{...updateCommand,playback:{...playback,title:"Tampered"}}}))?.status).toBe(503);
  }
  const endSignature=base64Url(await crypto.subtle.sign(signing,role.privateKey,activityEndSigningBytes(authorized.witness,updateCommand)));
  expect((await updateSend("",{...authorized.value,role_core_signature_b64url:endSignature}))?.status).toBe(503);
  expect((await updateSend("",{...authorized.value,request:{...updateCommand,revision:7}}))?.status).toBe(503);
  await retirePairedRelease(true);
  expect((await updateSend("",authorized.value))?.status).toBe(503);
  await retirePairedRelease(false);
  expect(deliveries).toHaveLength(0);
  const replay=(await Promise.all([updateSend("",authorized.value),updateSend("",authorized.value)])).map(response=>response?.status);
  expect(replay).toContain(200);
  expect(replay.filter(status=>status!==200)).toHaveLength(1);
  expect([409,503]).toContain(replay.find(status=>status!==200));
  expect(deliveries).toHaveLength(1);
  const packet=deliveries.pop()!;
  const providerHeaders=new Headers(packet.init.headers);
  expect(providerHeaders.get("apns-topic")).toBe("dev.djconnect.ios.push-type.liveactivity");
  expect(providerHeaders.get("apns-push-type")).toBe("liveactivity");
  expect(packet.url).toBe((environment==="sandbox"?"https://api.sandbox.push.apple.com":"https://api.push.apple.com")+"/3/device/"+"22".repeat(32));
  expect(JSON.parse(String(packet.init.body))).toEqual({aps:{timestamp:Math.floor((playbackMode?updateCommand.issued_at_ms:updateCommand.source_observed_at_ms)/1000),event:"update",
   "content-state":playbackMode ? {schema:"djc_activity_playback/1",
    presentation_id:environment==="production"?"16DB60D0-52F2-498E-A8B4-D1948879C611":original.presentation_id,
    presentation_generation:environment==="production"?"88A23070-1D78-493D-ADB8-D0B9DA593317":original.presentation_generation,
    revision:updateCommand.revision,source_observed_at_ms:updateCommand.source_observed_at_ms,source_expires_at_ms:updateCommand.source_expires_at_ms,
    activity_update_timestamp:Math.floor(updateCommand.issued_at_ms/1000),playback} : {observedAt:updateCommand.source_observed_at_ms/1000-978307200,expiresAt:updateCommand.source_expires_at_ms/1000-978307200},
   "stale-date":Math.floor(updateCommand.source_expires_at_ms/1000)}});
  expect((await updateSend("/challenge",{...updateCommand,operation_id:crypto.randomUUID(),revision:2}))?.status).toBe(409);
  expect((await updateSend("/challenge",{...updateCommand,operation_id:crypto.randomUUID(),source_observed_at_ms:updateCommand.source_observed_at_ms+1000}))?.status).toBe(409);
  const next=await proof({...updateCommand,operation_id:crypto.randomUUID(),revision:2,issued_at_ms:updateCommand.issued_at_ms+1000,
   source_observed_at_ms:updateCommand.source_observed_at_ms+1000});
  let entered!:()=>void, release!:()=>void;
  const providerEntered=new Promise<void>(resolve=>{entered=resolve;});
  const providerRelease=new Promise<void>(resolve=>{release=resolve;});
  providerMock.mockImplementationOnce(async (url,init)=>{
   deliveries.push({url:String(url),init:init!});
   entered();
   await providerRelease;
   throw new Error("synthetic transport ambiguity");
  });
  const uncertain=updateSend("",next.value);
  try {
   expect(await Promise.race([providerEntered.then(()=>true),uncertain.then(()=>false)])).toBe(true);
   // The end must not be sent over an update still at the provider.
   if(projectMode) {
    earlyEnd=dispatch("",permitted);
    await new Promise(resolve=>setTimeout(resolve,60));
   }
   expect(deliveries).toHaveLength(1);
  } finally {release();}
  const ambiguous=(await uncertain)!;
  expect(ambiguous.status).toBe(202);
  expect(await ambiguous.json()).toEqual({version:1,state:"unknown"});
  expect((await updateSend("",next.value))?.status).toBe(503);
  expect(deliveries.length).toBeGreaterThanOrEqual(1);
  deliveries.shift();
 }
 // Exercise the same-second terminal race, with two simultaneous callers.
 const endBoundary=Math.floor(Date.now()/1000);
 if(hasUpdates&&!earlyEnd) {
  const claimed=await env.DB.prepare("UPDATE ordinary_activity_update_attempts SET source_timestamp=? WHERE credential_id=? AND revision=2 AND state<>'pending'").bind(endBoundary,credential.id).run();
  expect(claimed.meta.changes).toBe(1);
 }
 const outcomes=(await Promise.all([earlyEnd??dispatch("",permitted),dispatch("",permitted)])).map(response=>response?.status);
 expect(outcomes.sort()).toEqual([200,503]);
 expect(deliveries).toHaveLength(1);
 const apnsOrigin=environment==="sandbox"?"https://api.sandbox.push.apple.com":"https://api.push.apple.com";
 expect(deliveries[0].url).toBe(apnsOrigin+"/3/device/"+"22".repeat(32));
 expect(deliveries[0].init.redirect).toBe("manual");
 const deliveredHeaders=new Headers(deliveries[0].init.headers);
 expect(deliveredHeaders.get("apns-topic")).toBe("dev.djconnect.ios.push-type.liveactivity");
 expect(deliveredHeaders.get("apns-push-type")).toBe("liveactivity");
 const {aps}=JSON.parse(String(deliveries[0].init.body));
 expect(aps.event).toBe("end");
 if(hasUpdates&&!earlyEnd) expect(aps.timestamp).toBeGreaterThan(endBoundary);
 expect(Object.keys(aps["content-state"]).sort()).toEqual(["expiresAt","observedAt"]);
 expect((await dispatch("",permitted))?.status).toBe(503);
 expect((await updateSend("/challenge",{...updateCommand,operation_id:crypto.randomUUID(),revision:3,
  source_observed_at_ms:updateCommand.source_observed_at_ms+2000}))?.status).toBe(503);
 expect((await send("challenge",{...original,operation_id:crypto.randomUUID()}))?.status).toBe(503);
});

import {projectMobileWidgetRoleStatusSigningBytes,projectMacWidgetRoleStatusPath,projectMacWidgetRoleStatusSigningBytes} from "../src/native-push/project-mac-widget-role-status";
/** Real Worker/D1/P256 role tests. Native registered-key rows below are declared
 * synthetic storage-boundary fixtures, not Apple evidence or device admission. */
import cbor from "cbor";
import * as pki from "pkijs";
import { createExecutionContext,env,waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import m1 from "../migrations/0001_initial.sql?raw";
import m2 from "../migrations/0002_install_tokens.sql?raw";
import m3 from "../migrations/0003_encrypt_apns_tokens.sql?raw";
import m4 from "../migrations/0004_bootstrap_proofs.sql?raw";
import m5 from "../migrations/0005_install_token_revoke.sql?raw";
import m6 from "../migrations/0006_privacy_safe_diagnostics.sql?raw";
import m7 from "../migrations/0007_restrict_apns_push_contract.sql?raw";
import m8 from "../migrations/0008_restore_bootstrap_proof_metadata.sql?raw";
import m9 from "../migrations/0009_surface_push.sql?raw";
import m10 from "../migrations/0010_surface_delegations.sql?raw";
import m11 from "../migrations/0011_surface_enrollment_authorizations.sql?raw";
import m12 from "../migrations/0012_watch_lifecycle.sql?raw";
import m13 from "../migrations/0013_push_registration_erasure.sql?raw";
import m14 from "../migrations/0014_native_installation_publisher.sql?raw";
import m15 from "../migrations/0015_native_installation_surface_roles.sql?raw";
import m16 from "../migrations/0016_native_installation_apple_key.sql?raw";
import m17 from "../migrations/0017_native_installation_role_challenges.sql?raw";
import m40 from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import m41 from "../migrations/0041_native_project_widget_release_roles.sql?raw";
import m43 from "../migrations/0043_native_project_widget_reauthorization.sql?raw";
import m46 from "../migrations/0046_native_project_mobile_widget_internal.sql?raw";
import m44 from "../migrations/0044_native_project_mac_widget_role.sql?raw";
import worker from "../src/index";
import * as appleEvidence from "../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import {firstKeyRegisterBytes,installationFirstKeyAudience,type FirstKeyChallenge} from "../src/native-push/first-key-wire";
import {createProtectedProjectReleaseIntake,projectReleaseProvenanceBytes} from "../src/native-push/project-release-catalog";
import {projectWidgetRole} from "../src/native-push/project-widget-role";
import {sha256Hex} from "../src/crypto";
import {createInstallationReauthorization,reauthorizationPrefix,reauthorizationSigningBytes} from "../src/native-push/installation-reauthorization";
import { issueInstallToken } from "../src/repositories/installTokens";
import { base64Encode, base64Url } from "../src/crypto";
import { canonical } from "../src/surface-push/wire";
import { ISSUER_PREFIX, signingBytes, type Enrolment, type Statement } from "../src/surface-push/issuer-wire";
import { createInstallationPublisher } from "../src/native-push/installation-publisher";
import { createInstallationSurfaceEnrol, installationEnrolPath, installationEnrolSigningBytes } from "../src/native-push/installation-surface-enrol";
import { createInstallationSurfaceService } from "../src/native-push/installation-surface-dispatch";
import { installationNativePolicy, macWidgetApplePolicy, watchWidgetApplePolicy } from "../src/native-push/installation-policy";
import type { AppEnv } from "../src/types";

const db = env.DB, origin = "https://api.djconnect.dev";
const config = { ...env, APNS_ENVIRONMENT: "sandbox", APNS_PRIVATE_KEY: "", DJCONNECT_RELAY_SECRET: "fixture-not-operator",
 APNS_TOKEN_ENCRYPTION_KEY: btoa("0123456789abcdef0123456789abcdef") } as AppEnv;
let credential: Awaited<ReturnType<typeof issueInstallToken>>, other: typeof credential;
let key: CryptoKeyPair, receipt: Record<string, unknown>, declaration: Enrolment;
let original: Record<string, unknown>, spki: ArrayBuffer;
const op = () => {
 const time = Date.now().toString(16).padStart(12, "0");
 return `${time.slice(0, 8)}-${time.slice(8)}-7000-8000-${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
};
const bytesHash = async (value: ArrayBuffer) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", value)),
 value => value.toString(16).padStart(2, "0")).join("");
const post = (path: string, body: unknown, bearer?: string) => new Request(origin + path, { method: "POST", headers: {
 "content-type": "application/json", ...(bearer ? { authorization: "Bearer " + bearer } : {}) }, body: canonical(body) });
async function enrolBody(value = declaration, native = receipt) {
 return { contract_version: 1, first_key_receipt: native, delegation: value,
  signature: base64Url(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey,
   installationEnrolSigningBytes(native, value))) };
}
async function enrolled() {
 const reply = await createInstallationSurfaceEnrol(config, () => true)(post(installationEnrolPath, await enrolBody(), credential.token));
 expect(reply.status).toBe(200);
 return await reply.json() as Record<string, unknown>;
}
async function signed(action: "challenge" | "issue" | "status" | "withdraw", extra: object = {}) {
 const payload = { contract_version: 1, purpose: "surface_push", action, operation_id: op(), delegation_id: declaration.delegation_id,
  delegation_revision: 1, key_thumbprint: (await enrolledHash()), ...extra } as Statement;
 return post(ISSUER_PREFIX + action, { payload, signature: base64Url(await crypto.subtle.sign(
  { name: "ECDSA", hash: "SHA-256" }, key.privateKey, signingBytes(ISSUER_PREFIX + action, payload))) });
}
async function enrolledHash() {
 const { thumbprint } = await import("../src/surface-push/issuer-wire");
 return thumbprint(declaration.public_key);
}
async function issued(service: ReturnType<typeof createInstallationSurfaceService>, enrol=true) {
 if(enrol)await enrolled();
 const challengeRequest = await signed("challenge");
 const original = (await challengeRequest.clone().json() as { payload: Statement }).payload;
 const response = await service(challengeRequest);
 const challenge = await response.json() as {challenge_id: string; nonce: string; scope_digest: string};
 expect(response.status).toBe(200);
 const issue = { ...original, action: "issue", challenge_id: challenge.challenge_id,
  nonce: challenge.nonce, scope_digest: challenge.scope_digest } as Statement;
 const result = await service(post(ISSUER_PREFIX + "issue", { payload: issue, signature: base64Url(
  await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, signingBytes(ISSUER_PREFIX + "issue", issue))) }));
 const body = await result.json() as {credential: string};
 expect(result.status).toBe(200);
 expect(body.credential).toMatch(/^djcs_/);
 return body.credential;
}
function registration() {
 return { contract_version: 1, registration_id: "native-widget", generation: "original-widget-generation", revision: 1,
  operation_id: op(), binding_id: declaration.binding_id, device_binding: declaration.device_binding,
  owner_binding: declaration.owner_binding, expires_at_ms: declaration.policy.original_grant_expires_at_ms,
  token_role: "widget", platform: "ios", apns_environment: "sandbox",
  target: { ...declaration.policy.target, instance_id: "native-widget-instance" }, apns_token: "01".repeat(32) };
}
function coordinate(value: ReturnType<typeof registration>) {
 const { contract_version, registration_id, generation, revision, binding_id, device_binding, owner_binding } = value;
 return { contract_version, registration_id, generation, revision, binding_id, device_binding, owner_binding, operation_id: op() };
}
beforeAll(async () => {
 for (const schema of [m1,m2,m3,m4,m5,m6,m7,m8,m9,m10,m11,m12,m13,m14,m15,m16,m17,m40,m41,m43,m44,m46]) {
  const triggers = schema.match(/CREATE TRIGGER[\s\S]*?END;/g) ?? [];
  const plain = schema.replace(/CREATE TRIGGER[\s\S]*?END;/g, "").replace(/^--.*$/gm, "");
  for (const sql of plain.split(";").map(s => s.trim()).filter(Boolean)) await db.prepare(sql).run();
  for (const sql of triggers) await db.prepare(sql).run();
 }
 const provider = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, true, ["sign","verify"]) as CryptoKeyPair;
 const pem = base64Encode(new Uint8Array(await crypto.subtle.exportKey("pkcs8", provider.privateKey)));
 config.APNS_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\n" + pem + "\n-----END PRIVATE KEY-----";
 config.APNS_TEAM_ID = "TEAM123456";
 config.APNS_KEY_ID = "KEY1234567";
});
afterEach(() => vi.restoreAllMocks());
beforeEach(async () => {
 for (const table of ["native_project_widget_rotation_commits","native_installation_project_widget_roles","apple_project_push_release_revoked_authorities","apple_project_push_releases","native_installation_role_challenges","native_installation_surface_bindings","surface_push_targets","surface_push_operations",
 "surface_push_issuer_operations","surface_push_capabilities","surface_push_delegations","surface_push_operator_operations",
 "native_installation_first_key","native_installation_pair_publications","native_installation_consent_withdrawals",
 "native_installation_key_retirements","native_installation_key_decisions","install_tokens"]) await db.prepare("DELETE FROM " + table).run();
 credential = await issueInstallToken(db, { ha_install_id: "same-ha-fixture" });
 other = await issueInstallToken(db, { ha_install_id: "same-ha-fixture" });
 key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign","verify"]) as CryptoKeyPair;
 spki = await crypto.subtle.exportKey("spki", key.publicKey) as ArrayBuffer;
 const pub = { contract_version: 1, install_credential_id: credential.id, operation_id: "synthetic-native-operation",
  pairing_generation: "native-generation", pair_binding: "1".repeat(64), owner_binding: "2".repeat(64),
  device_binding: "3".repeat(64), core_key_thumbprint: await bytesHash(spki),
  request_expires_at_ms: Date.now() + 60_000, consent_revision: 1 };
 expect((await createInstallationPublisher(db, origin, () => true)(post("/v1/push/native/installation/publisher/operation", pub, credential.token))).status).toBe(200);
 original = Object.fromEntries(["contract_version","operation_id","pairing_generation","pair_binding","owner_binding","device_binding","core_key_thumbprint"].map(k => [k, pub[k as keyof typeof pub]]));
 receipt = { contract_version: 1, operation_id: pub.operation_id, api_installation_id: "synthetic-native-installation",
  install_credential_id: credential.id, pairing_generation: pub.pairing_generation, registry_generation: "synthetic-native-registry",
  key_revision: 1, core_key_thumbprint: pub.core_key_thumbprint, transcript_sha256: "4".repeat(64),
  expires_at_ms: pub.request_expires_at_ms, state: "registered" };
 // Explicit synthetic enrolled-native storage boundary. No fixture is used as
 // an actual first-key/verifier/provider/SDK qualification outside this worker.
 await db.prepare(`INSERT INTO native_installation_first_key
  (credential_id,operation_id,installation_id,policy_id,pair_binding,original_request,challenge,expires_at_ms,
   key_spki,transcript_sha256,receipt) VALUES(?,?,?,?,?,?,?,?,?,?,?)`).bind(credential.id, pub.operation_id,
  receipt.api_installation_id, installationNativePolicy.id, pub.pair_binding, canonical(original), "{}", pub.request_expires_at_ms,
  base64Encode(new Uint8Array(spki)), receipt.transcript_sha256, canonical(receipt)).run();
 // Explicit synthetic saved-verifier metadata for the initial-role boundary.
 await db.prepare(`UPDATE native_installation_first_key SET apple_key_id_b64=?,apple_public_key_spki_b64=?,
  apple_assertion_policy_json=?,apple_counter=0,apple_evidence_expires_at_ms=?,apple_status_expires_at_ms=?`)
  .bind(base64Encode(new Uint8Array(32)),base64Encode(new Uint8Array(spki)),
   canonical({profile:"host_wake_apple_assertion_properties_v2",app_identifier:installationNativePolicy.apple.app_identifier,
    bundle_version:installationNativePolicy.apple.minimum_bundle_version,launch_validation_category_b64:"AwAAAA=="}),
   Date.now()+240000,Date.now()+240000).run();
 const jwk = await crypto.subtle.exportKey("jwk", key.publicKey) as JsonWebKey;
 declaration = { contract_version: 1, purpose: "surface_push", action: "enrol", operation_id: op(),
  delegation_id: "fixture-delegation", expected_revision: 0, approval_reference: String(receipt.registry_generation),
  install_id: String(receipt.api_installation_id), device_binding: "5".repeat(64), owner_binding: "6".repeat(64),
  grant_binding: "7".repeat(64), source_binding: "8".repeat(64), binding_id: "9".repeat(64),
  public_key: { kty: "EC", crv: "P-256", x: jwk.x!, y: jwk.y! }, policy: {
   token_role: "widget", platform: "ios", apns_environment: "sandbox", target: { app_bundle_id: "dev.djconnect.ios",
    extension_bundle_id: "dev.djconnect.ios.track-insight-widget", widget_kind: "DJConnectSessionWidget" },
   activity_profile: null, external_content_allowed: false, original_grant_expires_at_ms: Date.now() + 180_000,
   max_operations: 10, max_events: 5, max_challenges: 4 } };
});
it.each(["ios","ipados","watchos","macos","macos_measured","ios_internal","ipados_internal","watchos_internal"] as const)
("uses actual native first-key, protected project role and final Widget APNs fence (%s)",async lane=>{
 const internal=lane==="ios_internal"||lane==="ipados_internal"||lane==="watchos_internal";
 const measured=lane==="macos_measured";
 const platform=lane==="macos_measured"?"macos":lane==="ios_internal"?"ios":lane==="ipados_internal"?"ipados":lane==="watchos_internal"?"watchos":lane;
 const role=projectWidgetRole(platform,internal?"sandbox":undefined)!;
 const sandbox=role.apnsEnvironment==="sandbox";
 const build={ios:"7612391",ipados:"7843219",watchos:"9947821",macos:"8725831"}[platform];
 const mac=platform==="macos",realm=role.apnsEnvironment,category=sandbox?3:2;
 const categoryB64=sandbox?"AwAAAA==":"AgAAAA==";
 const macOriginalCutoff=Date.now()+3_000;
 if(mac)await db.prepare("UPDATE native_installation_pair_publications SET request_expires_at_ms=? WHERE operation_id=?")
  .bind(macOriginalCutoff,original.operation_id).run();
 const authority="b".repeat(64);
 const sandboxKey=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]) as CryptoKeyPair;
 const sandboxPem="-----BEGIN PRIVATE KEY-----\n"+base64Encode(new Uint8Array(await crypto.subtle.exportKey("pkcs8",sandboxKey.privateKey)))+"\n-----END PRIVATE KEY-----";
 const originConfig={...config,PROJECT_RELEASE_CATALOG_AUTHORITY:authority,
  APNS_ENVIRONMENT:"production" as const,APNS_SANDBOX_KEY_ID:"SNDBOX1234",APNS_SANDBOX_PRIVATE_KEY:sandboxPem,
  APNS_PRODUCTION_KEY_ID:"PROD123456",APNS_PRODUCTION_PRIVATE_KEY:config.APNS_PRIVATE_KEY};
 const provider=vi.spyOn(globalThis,"fetch").mockImplementation(async url=>{
  expect(String(url)).toBe((sandbox?"https://api.sandbox.push.apple.com":"https://api.push.apple.com")+"/3/device/"+"01".repeat(32));
  return new Response(null,{status:200});
 });
 const run=(async (request:Request)=>{
  const ctx=createExecutionContext();
  const response=await worker.fetch(request,originConfig,ctx);
  await waitOnExecutionContext(ctx);
  return response;
 }) as ReturnType<typeof createInstallationSurfaceService>;
 const runNoPin=async(request:Request)=>{
  const ctx=createExecutionContext();
  const response=await worker.fetch(request,config,ctx);
  await waitOnExecutionContext(ctx);
  return response;
 };
 const app="ZEML4LPXH4."+role.bundleId;
 const apple = await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]) as CryptoKeyPair;
 const appleID=base64Encode(new Uint8Array(await crypto.subtle.digest("SHA-256",await crypto.subtle.exportKey("raw",apple.publicKey))));
 const appleSPKI=base64Encode(new Uint8Array(await crypto.subtle.exportKey("spki",apple.publicKey)));
 await db.prepare("DELETE FROM native_installation_first_key WHERE credential_id=?").bind(credential.id).run();
 const verifier=vi.spyOn(appleEvidence,"verifyAppleAttestationEvidence").mockImplementation(async (_a,_b,_c,policy)=>{
  if(policy.app_identifier!==app||policy.app_attest_environment!==role.appAttestEnvironment||policy.launch_validation_category_b64!==categoryB64)return null;
  return {bundle_version:build,...(measured?{mac_cdhash_sha256:"1".repeat(64)}:{}),public_key_spki_b64:appleSPKI,
   launch_validation_category_b64:categoryB64,expires:Date.now()+240000,statusExpiresAt:Date.now()+240000,
   receiptCertificates:{issuer_b64:"AA==",signer_b64:"AA=="}};
 });
 const native=async(action:string,body:object,expiry:number|null)=>{
  const at=Date.now();
  const decision={...original,api_audience:installationFirstKeyAudience,action,decision_id:crypto.randomUUID(),
   install_credential_id:credential.id,request_sha256:await sha256Hex(canonical(body)),issued_at_ms:at,
   expires_at_ms:Math.min(at+9000,expiry??Infinity),operation_expires_at_ms:expiry};
  return new Request(origin+"/v1/push/native/key/"+action,{method:"POST",headers:{"content-type":"application/json",
   authorization:"Bearer "+credential.token,"x-djc-first-key-currentness":canonical(decision)},body:canonical(body)});
 };
 const d={schema_version:1,kind:"apple_project_push_release_v1",profile:role.profile,platform,
  ...(measured?{mac_cdhash_sha256:"1".repeat(64)}:{}),
  bundle_id:role.bundleId,team_id:"ZEML4LPXH4",build,source_sha:"a".repeat(40),signed_artifact_sha256:"b".repeat(64),
  signed_executable_sha256:"c".repeat(64),artifact_format:sandbox?"djconnect-signed-app-tree-v1":"sha256-ipa-v1",distribution:sandbox?"development":"testflight",apns_environment:realm,
  app_attest_environment:role.appAttestEnvironment,app_attest_signing_shape:mac?"mac_cdhash_no_environment":role.appAttestEnvironment,roles:[role.role],
  expires_at_ms:Date.now()+180_000,extension_bundle_id:role.extensionBundle,extension_executable_sha256:"d".repeat(64)};
 const raw=canonical(d),digest=await sha256Hex(raw);
 const pin={repositoryId:1264041589,workflowPath:".github/workflows/fixture-issuer.yml",environment:"fixture-only",profile:role.profile};
 const write=createProtectedProjectReleaseIntake(db,pin,async(bytes,evidence)=>{
  if(bytes.toHex()!==projectReleaseProvenanceBytes(raw).toHex()||evidence.toHex()!=="7f")return null;
  return {...pin,kind:"verified_apple_project_release_provenance_v1",descriptorDigest:digest,sourceSha:d.source_sha,
   signedArtifactSha256:d.signed_artifact_sha256,signedExecutableSha256:d.signed_executable_sha256,
   extensionExecutableSha256:d.extension_executable_sha256,workflowArtifactDigest:"f".repeat(64),runId:"61",runAttempt:"1",artifactId:"151"};
 },authority);
 await expect(write(raw,Uint8Array.of(3),new AbortController().signal)).rejects.toThrow();
 if(mac)await write(raw,Uint8Array.of(127),new AbortController().signal);
 const begun=await run(await native("challenge",original,null));
 expect(begun.status).toBe(200);
 const challenge=await begun.json<FirstKeyChallenge>();
 const transcript=firstKeyRegisterBytes(challenge,original as unknown as import("../src/native-push/first-key-wire").FirstKeyPairBinding,installationFirstKeyAudience);
 const proof={...challenge,...original,core_public_key_spki_b64:base64Encode(new Uint8Array(spki)),
  core_signature_b64url:base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,transcript)),
  apple_proof:{kind:"attestation",key_id_b64:appleID,proof_b64:"AA=="}};
 const first=await run(await native("register",proof,challenge.expires_at_ms));
 expect(first.status).toBe(200);
 receipt=await first.json<Record<string,unknown>>();
 expect(receipt).toMatchObject({state:"registered",install_credential_id:credential.id});
 expect(verifier.mock.calls.at(-1)?.[3]).toMatchObject({app_identifier:app,app_attest_environment:role.appAttestEnvironment});
 declaration={...declaration,approval_reference:String(receipt.registry_generation),install_id:String(receipt.api_installation_id),
  policy:{...declaration.policy,platform:role.targetPlatform as "ios"|"watchos"|"macos",apns_environment:realm,
   original_grant_expires_at_ms:Date.now()+100_000,target:{app_bundle_id:role.bundleId,extension_bundle_id:role.extensionBundle,
    widget_kind:role.kind}}};
 const projectEnrol=async(selected=declaration,signPlatform:string=platform)=>{
  const statement=installationEnrolSigningBytes(receipt,selected,signPlatform);
  return {contract_version:1,first_key_receipt:receipt,delegation:selected,project_release_platform:platform,
   signature:base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,statement))};
 };
 expect((await runNoPin(post(installationEnrolPath,await projectEnrol(),credential.token))).status).toBe(403);
 if(!mac)expect((await run(post(installationEnrolPath,await projectEnrol(),credential.token))).status).toBe(403);
 if(!mac)await write(raw,Uint8Array.of(127),new AbortController().signal);
 const initialPublication=String(receipt.operation_id);
 const mobile=platform!=="macos";
 const statusBody=async(selectedBuild=build,publication=initialPublication,native=receipt,selectedMobile=mobile)=>{
  const nonce=base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const proof=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,
   selectedMobile&&mobile?projectMobileWidgetRoleStatusSigningBytes(native,publication,selectedBuild,nonce,platform,realm):
    projectMacWidgetRoleStatusSigningBytes(native,publication,selectedBuild,nonce));
  return {contract_version:1,first_key_receipt:native,publication_operation_id:publication,project_release_build:selectedBuild,nonce,
   ...(selectedMobile?{project_release_platform:platform,apns_environment:realm}:{}),core_signature_b64url:base64Url(proof)};
 };
 const roleStatus=(body:unknown,token=credential.token)=>run(post(projectMacWidgetRoleStatusPath,body,token));
 if(!mac)expect((await roleStatus(await statusBody(build,initialPublication,receipt,false))).status).toBe(403);
 if(mobile){
  const originalBody=await statusBody();
  expect((await roleStatus({...originalBody,project_release_platform:platform==="ios"?"ipados":"ios"})).status).toBe(403);
  expect((await roleStatus({...originalBody,apns_environment:sandbox?"production":"sandbox"})).status).toBe(403);
 }
 if(mac||mobile){
  const at=Date.now(),input=await statusBody();
  const response=await roleStatus(input);
  const observed=await response.json<Record<string,unknown>>();
  expect(response.status,JSON.stringify(observed)).toBe(200);
  expect(observed).toEqual({contract_version:1,role:platform==="watchos"?"watch_smart_stack":"widgetkit",platform,project_release_build:build,apns_environment:realm,
   app_attest_environment:role.appAttestEnvironment,first_key_receipt_sha256:await sha256Hex(canonical(receipt)),release_descriptor_sha256:digest,
   expires_at_ms:expect.any(Number),grant_expires_at_ms:d.expires_at_ms,publication_operation_id:initialPublication,nonce:input.nonce,
   prior_grant_binding:null,prior_source_binding:null});
  expect(Number(observed.expires_at_ms)).toBeGreaterThan(at);
  expect(Number(observed.expires_at_ms)).toBeLessThanOrEqual(Date.now()+5_000);
  expect(await db.prepare("SELECT count(*) AS n FROM surface_push_delegations").first()).toEqual({n:0});
  expect(await db.prepare("SELECT last_used_at FROM install_tokens WHERE id=?").bind(credential.id).first()).toEqual({last_used_at:null});
  expect(await db.prepare("SELECT count(*) AS n FROM native_installation_role_challenges").first()).toEqual({n:0});
  expect((await roleStatus(input,other.token)).status).toBe(403);
  expect((await roleStatus({...input,nonce:base64Url(new Uint8Array(32).buffer)})).status).toBe(403);
  expect((await roleStatus(await statusBody(String(BigInt(build)+1n)))).status).toBe(403);
  expect((await roleStatus(await statusBody(build,"wrong-publication"))).status).toBe(403);
  expect((await roleStatus(await statusBody(build,initialPublication,{...receipt,registry_generation:"foreign"}))).status).toBe(403);
  expect((await runNoPin(post(projectMacWidgetRoleStatusPath,input,credential.token))).status).toBe(403);
  await db.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  expect((await roleStatus(await statusBody())).status).toBe(401);
  await db.prepare("UPDATE install_tokens SET disabled=0 WHERE id=?").bind(credential.id).run();
  await db.prepare("INSERT INTO native_installation_consent_withdrawals VALUES(?,?,1)").bind(credential.id,original.pair_binding).run();
  expect((await roleStatus(await statusBody())).status).toBe(403);
  await db.prepare("DELETE FROM native_installation_consent_withdrawals WHERE credential_id=?").bind(credential.id).run();
 }
 if(mac){
  const saved=await db.prepare("SELECT apple_assertion_policy_json FROM native_installation_first_key").first<string>("apple_assertion_policy_json");
  expect(JSON.parse(saved!)).toMatchObject({app_identifier:app,launch_validation_category_b64:"AwAAAA==",verified_app_attest_environment:"production"});
  if(measured){
   expect(JSON.parse(saved!).mac_cdhash_sha256).toBe("1".repeat(64));
   await db.prepare("UPDATE native_installation_first_key SET apple_assertion_policy_json=json_set(apple_assertion_policy_json,'$.mac_cdhash_sha256',?)")
    .bind("2".repeat(64)).run();
   expect((await run(post(installationEnrolPath,await projectEnrol(),credential.token))).status).toBe(403);
   expect((await roleStatus(await statusBody())).status).toBe(403);
   await db.prepare("UPDATE native_installation_first_key SET apple_assertion_policy_json=?").bind(saved).run();
  }
  // Static signed CDhash/bin catalogue and a development category do not
  // prove production App Attest: the saved verifier realm is mandatory.
  await db.prepare("UPDATE native_installation_first_key SET apple_assertion_policy_json=json_remove(apple_assertion_policy_json,'$.verified_app_attest_environment')").run();
  expect((await run(post(installationEnrolPath,await projectEnrol(),credential.token))).status).toBe(403);
  expect((await roleStatus(await statusBody())).status).toBe(403);
  await db.prepare("UPDATE native_installation_first_key SET apple_assertion_policy_json=?").bind(saved).run();
  expect((await run(post(installationEnrolPath,await enrolBody(),credential.token))).status).toBe(403);
 }
 expect((await run(post(installationEnrolPath,await projectEnrol(declaration,"wrong-platform"),credential.token))).status).toBe(403);
 const otherRole=projectWidgetRole(platform==="watchos"?"ios":"watchos")!;
 const altered={...declaration,policy:{...declaration.policy,target:{app_bundle_id:otherRole.bundleId,
  extension_bundle_id:otherRole.extensionBundle,widget_kind:otherRole.kind}}};
 expect((await run(post(installationEnrolPath,await projectEnrol(altered),credential.token))).status).toBe(403);
 expect((await run(post(installationEnrolPath,await projectEnrol(),other.token))).status).toBe(403);
 const opened=await run(post(installationEnrolPath,await projectEnrol(),credential.token));
 expect(opened.status).toBe(200);
 expect(await db.prepare("SELECT descriptor_digest FROM native_installation_project_widget_roles").first()).toEqual({descriptor_digest:digest});
 await expect(db.prepare("UPDATE native_installation_first_key SET apple_counter=apple_counter+1 WHERE credential_id=?")
  .bind(credential.id).run()).rejects.toThrow();
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key WHERE credential_id=?")
  .bind(credential.id).first()).toEqual({apple_counter:0});
 if(internal){
  const count=()=>db.prepare("SELECT count(*) AS n FROM native_installation_live_delegations WHERE id=?")
    .bind(declaration.delegation_id).first<number>("n");
  expect(await count()).toBe(1);
  for(const field of ["app_attest_environment","apns_environment","app_attest_signing_shape"]){
   await db.prepare("UPDATE apple_project_push_releases SET descriptor=json_set(descriptor,?,'production') WHERE descriptor_digest=?")
    .bind("$."+field,digest).run();
   expect(await count()).toBe(0);
   await db.prepare("UPDATE apple_project_push_releases SET descriptor=? WHERE descriptor_digest=?").bind(raw,digest).run();
   expect(await count()).toBe(1);
  }
 }
 const bearer=await issued(run,false);
 const tokenRegistration={...registration(),platform:role.targetPlatform,apns_environment:realm};
 expect((await run(post("/v1/push/surface/register",{...tokenRegistration,apns_environment:sandbox?"production":"sandbox"},bearer))).status).toBe(403);
 expect((await run(post("/v1/push/surface/register",tokenRegistration,bearer))).status).toBe(200);
 expect((await run(post("/v1/push/surface/event",{...coordinate(registration()),event:"widget_reload"},bearer))).status).toBe(200);
 expect(provider).toHaveBeenCalledTimes(1);
 expect(provider.mock.calls[0]?.[1]?.headers).toMatchObject({"apns-topic":role.bundleId+".push-type.widgets","apns-push-type":"widgets"});
 const bearerToken=new Headers(provider.mock.calls[0]?.[1]?.headers).get("authorization")!.split(" ")[1]!;
 const jwtSegment=bearerToken.split(".")[0]!.replaceAll("-","+").replaceAll("_","/");
 expect(JSON.parse(atob(jwtSegment)).kid).toBe(sandbox?"SNDBOX1234":"PROD123456");
 if(mac){
  const jwt=bearerToken.split(".");
  const signerBytes=Uint8Array.from(atob(jwt[2]!.replaceAll("-","+").replaceAll("_","/")),c=>c.charCodeAt(0));
  expect(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},sandboxKey.publicKey,signerBytes,
   new TextEncoder().encode(jwt[0]+"."+jwt[1]))).toBe(true);
  const wrongContext=createExecutionContext();
  const wrong=await worker.fetch(post("/v1/push/surface/event",{...coordinate(registration()),event:"widget_reload"},bearer),
   {...originConfig,APNS_SANDBOX_KEY_ID:undefined,APNS_SANDBOX_PRIVATE_KEY:undefined},wrongContext);
  await waitOnExecutionContext(wrongContext);
  expect(wrong.status).toBeGreaterThanOrEqual(400);
  expect(provider).toHaveBeenCalledTimes(1);
 }
 if(platform==="ios"||platform==="ipados"){
  // App Attest doesn't identify iPhone vs iPad hardware. The release catalogue
  // must refuse conflicting bytes for the same signed mobile build across both.
  const otherPlatform=platform==="ios"?"ipados":"ios";
  const competing=canonical({...d,platform:otherPlatform,signed_executable_sha256:"6".repeat(64)});
  const competingDigest=await sha256Hex(competing);
  await db.prepare(`INSERT INTO apple_project_push_releases
   (authority,family,descriptor_digest,profile,platform,bundle,build,source,artifact,executable,expires_at,descriptor,provenance_digest)
   SELECT authority,?, ?,profile,?,bundle,build,source,artifact,?,expires_at,?,provenance_digest
   FROM apple_project_push_releases WHERE descriptor_digest=?`)
   .bind("5".repeat(64),competingDigest,otherPlatform,"6".repeat(64),competing,digest).run();
  expect((await run(post("/v1/push/surface/event",{...coordinate(registration()),event:"widget_reload"},bearer))).status).toBe(403);
  await db.prepare("DELETE FROM apple_project_push_releases WHERE descriptor_digest=?").bind(competingDigest).run();
 }
 const firstDelegation=declaration.delegation_id;
 const newer=String(BigInt(build)+1003n);
 const d2={...d,...(measured?{mac_cdhash_sha256:"2".repeat(64)}:{}),build:newer,source_sha:"e".repeat(40),signed_artifact_sha256:"7".repeat(64),
  signed_executable_sha256:"8".repeat(64),extension_executable_sha256:"9".repeat(64)};
 const raw2=canonical(d2),digest2=await sha256Hex(raw2);
 const write2=createProtectedProjectReleaseIntake(db,pin,async(bytes,evidence)=>{
  if(bytes.toHex()!==projectReleaseProvenanceBytes(raw2).toHex()||evidence.toHex()!=="78")return null;
  return {...pin,kind:"verified_apple_project_release_provenance_v1",descriptorDigest:digest2,sourceSha:d2.source_sha,
   signedArtifactSha256:d2.signed_artifact_sha256,signedExecutableSha256:d2.signed_executable_sha256,
   extensionExecutableSha256:d2.extension_executable_sha256,workflowArtifactDigest:"e".repeat(64),runId:"62",runAttempt:"1",artifactId:"152"};
 },authority);
 const renew={...declaration,operation_id:op(),delegation_id:"next-generic-widget"};
 const pub=async(suffix:string)=> {
  const publication={...original,install_credential_id:credential.id,operation_id:"next-project-publication-"+suffix,
   request_expires_at_ms:Date.now()+90_000,consent_revision:1};
  expect((await run(post("/v1/push/native/installation/publisher/operation",publication,credential.token))).status).toBe(200);
  return publication.operation_id;
 };
 const nextPub=await pub("a"),project={platform,build:newer};
 const challengeBody=async(publication:string, next:Enrolment=renew, scope:{platform:string;build:string}|null=project)=>{
  const signature=base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,
   reauthorizationSigningBytes("challenge",receipt,publication,next,scope??undefined)));
  return {contract_version:1,first_key_receipt:receipt,publication_operation_id:publication,delegation:next,signature,
   ...(scope?{project_release_platform:scope.platform,project_release_build:scope.build}:{})};
 };
 const start=async(publication:string=nextPub,next=renew,scope:{platform:string;build:string}|null=project)=>
  run(post(reauthorizationPrefix+"challenge",await challengeBody(publication,next,scope),credential.token));
 expect((await start()).status).toBe(403); // signed claim with no qualified release is not authority
 if(mac||mobile)expect((await roleStatus(await statusBody(newer))).status).toBe(403);
 await write2(raw2,Uint8Array.of(0x78),new AbortController().signal);
 if(mac||mobile){
  if(mac)await new Promise(resolve=>setTimeout(resolve,Math.max(1,macOriginalCutoff-Date.now()+10)));
  const eligible=await roleStatus(await statusBody(newer));
  expect(eligible.status,await eligible.clone().text()).toBe(200); // linked publication survives its request TTL
  expect(await eligible.json()).toMatchObject({project_release_build:newer,release_descriptor_sha256:digest2,grant_expires_at_ms:d2.expires_at_ms,
   prior_grant_binding:declaration.grant_binding,prior_source_binding:declaration.source_binding});
  expect((await roleStatus(await statusBody(newer,nextPub))).status).toBe(403); // not linked yet
 }

 expect((await start(nextPub,renew,null)).status).toBe(403);
 expect((await runNoPin(post(reauthorizationPrefix+"challenge",await challengeBody(nextPub,renew,null),credential.token))).status).toBe(403);
 expect((await start(nextPub,{...renew,owner_binding:"f".repeat(64)})).status).toBe(403);
 expect((await start(nextPub,renew,{...project,build:String(BigInt(build)-1n)})).status).toBe(403);
 const requested=await start();
 const approvedChallenge=await requested.json() as Record<string,unknown>;
 expect(requested.status,JSON.stringify(approvedChallenge)).toBe(200);
 const makeAssertion=async(challenge:Record<string,unknown>,claimedBuild=newer,observedCategory=category,counter=1,next=renew,shape="standard")=>{
  const properties=new Map<string,unknown>([["apple_validation_category_01",Buffer.from([observedCategory,0,0,0])]]);
  if(measured&&shape!=="buildOnly"){
   properties.set("apple_cd_hash_hash_01",Buffer.from((claimedBuild===newer?"2":"1").repeat(64),"hex"));
   properties.set("apple_cd_hash_type_01",shape==="integer"?2:Buffer.from([2]));
   if(shape==="mixed")properties.set("apple_bundle_version_01",claimedBuild);
  }else properties.set("apple_bundle_version_01",claimedBuild);
  const props=cbor.encode(properties);
  const auth=new Uint8Array(37+props.length);
  auth.set(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(app))));
  auth[32]=0xc0;new DataView(auth.buffer).setUint32(33,counter,false);auth.set(props,37);
  const client=new Uint8Array(await crypto.subtle.digest("SHA-256",reauthorizationSigningBytes("register",receipt,challenge,next,project)));
  const combined=new Uint8Array(auth.length+client.length);combined.set(auth);combined.set(client,auth.length);
  const nonce=await crypto.subtle.digest("SHA-256",combined);
  const rawSig=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},apple.privateKey,nonce);
  const proof_b64=base64Encode(new Uint8Array(cbor.encode(new Map([["signature",Buffer.from(pki.createCMSECDSASignature(rawSig))],
   ["authenticatorData",Buffer.from(auth)]]))));
  return {contract_version:1,challenge,first_key_receipt:receipt,delegation:next,
   project_release_platform:platform,project_release_build:newer,apple_proof:{kind:"assertion",key_id_b64:appleID,proof_b64}};
 };
 const register=async(body:unknown,bearer=credential.token)=>run(post(reauthorizationPrefix+"register",body,bearer));
 expect((await register(await makeAssertion(approvedChallenge,newer),other.token)).status).toBe(403);
 expect((await register(await makeAssertion(approvedChallenge,build))).status).toBe(403);
 const wrongRealm=await start(await pub("realm"));
 expect(wrongRealm.status).toBe(200);
 expect((await register(await makeAssertion(await wrongRealm.json() as Record<string,unknown>,newer,sandbox?2:3))).status).toBe(403);
 if(measured){
  for(const shape of ["integer","buildOnly","mixed"]){
   const response=await start(await pub(shape));
   expect(response.status).toBe(200);
   const malformed=await makeAssertion(await response.json() as Record<string,unknown>,newer,category,1,renew,shape);
   expect((await register(malformed)).status).toBe(403);
  }
  expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first()).toEqual({apple_counter:0});
 }
 // Introduce independently conflicting release bytes after the challenge.
 // Even a correct same-key/realm/build proof must not pass the final catalogue fence.
 const racingResponse=await start(await pub("ambiguous"));
 expect(racingResponse.status).toBe(200);
 const conflicting=canonical({...d2,signed_executable_sha256:"4".repeat(64)});
 const conflictingDigest=await sha256Hex(conflicting);
 await db.prepare(`INSERT INTO apple_project_push_releases
 (authority,family,descriptor_digest,profile,platform,bundle,build,source,artifact,executable,expires_at,descriptor,provenance_digest)
 SELECT authority,?,?,profile,platform,bundle,build,source,artifact,?,expires_at,?,provenance_digest
 FROM apple_project_push_releases WHERE descriptor_digest=?`)
 .bind("6".repeat(64),conflictingDigest,"4".repeat(64),conflicting,digest2).run();
 expect((await register(await makeAssertion(await racingResponse.json() as Record<string,unknown>))).status).toBe(403);
 await db.prepare("DELETE FROM apple_project_push_releases WHERE descriptor_digest=?").bind(conflictingDigest).run();
 // Exercise actual D1 rollback when a later generation CAS misses, not just
 // a pre-check rejection. The one-shot remains unusable.
 const aborting={...renew,operation_id:op(),delegation_id:"must-rollback-project-role"};
 const abortResponse=await start(await pub("rollback"),aborting);
 expect(abortResponse.status).toBe(200);
 const abortingProof=await makeAssertion(await abortResponse.json() as Record<string,unknown>,newer,category,1,aborting);
 await db.prepare(`CREATE TRIGGER fixture_project_link_cas_miss BEFORE UPDATE OF delegation_id ON native_installation_project_widget_roles
 WHEN NEW.delegation_id='must-rollback-project-role' BEGIN SELECT RAISE(IGNORE); END;`).run();
 try {
  expect((await register(abortingProof)).status).toBe(503);
 } finally { await db.prepare("DROP TRIGGER fixture_project_link_cas_miss").run(); }
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first()).toEqual({apple_counter:0});
 expect(await db.prepare("SELECT 1 FROM native_project_widget_rotation_commits WHERE delegation_id=?").bind(aborting.delegation_id).first()).toBeNull();
 expect(await db.prepare("SELECT 1 FROM surface_push_delegations WHERE id=?").bind(aborting.delegation_id).first()).toBeNull();
 expect(await db.prepare("SELECT revoked_at FROM surface_push_delegations WHERE id=?").bind(firstDelegation).first()).toEqual({revoked_at:null});
 expect(await db.prepare("SELECT state FROM surface_push_targets").first()).toEqual({state:"active"});
 const winningResponse=await start(await pub("win"));
 expect(winningResponse.status).toBe(200);
 const winning=await makeAssertion(await winningResponse.json() as Record<string,unknown>);
 const accepted=await register(winning);
 const ack=await accepted.json();
 expect(accepted.status,JSON.stringify(ack)).toBe(200);
 expect(ack).toMatchObject({success:true,delegation_id:renew.delegation_id});
 expect((await register(winning)).status).toBe(403);
 if(mac||mobile){
  const linked=String(winning.challenge.publication_operation_id);
  expect((await roleStatus(await statusBody(newer,initialPublication))).status).toBe(403); // superseded published pair
  expect((await roleStatus(await statusBody(newer,linked))).status).toBe(200);
  expect((await roleStatus(await statusBody(build,linked))).status).toBe(403); // approved old build is still a downgrade

 }

 expect(await db.prepare("SELECT delegation_id,descriptor_digest,signed_build,generation FROM native_installation_project_widget_roles").first())
  .toEqual({delegation_id:renew.delegation_id,descriptor_digest:digest2,signed_build:newer,generation:1});
 expect(await db.prepare("SELECT apple_counter,json_extract(apple_assertion_policy_json,'$.bundle_version') AS first_build FROM native_installation_first_key").first())
  .toEqual({apple_counter:1,first_build:build});
 expect(await db.prepare("SELECT revoked_at FROM surface_push_delegations WHERE id=?").bind(firstDelegation).first("revoked_at")).not.toBeNull();
 expect(await db.prepare("SELECT ciphertext,nonce,state FROM surface_push_targets").first())
  .toEqual({ciphertext:null,nonce:null,state:"revoked"});
 expect((await run(post("/v1/push/surface/event",{...coordinate(registration()),event:"widget_reload"},bearer))).status).toBe(403);
 declaration=renew;
 const renewedBearer=await issued(run,false);
 expect((await run(post("/v1/push/surface/register",tokenRegistration,renewedBearer))).status).toBe(200);
 expect((await run(post("/v1/push/surface/event",{...coordinate(registration()),event:"widget_reload"},renewedBearer))).status).toBe(200);
 expect(provider).toHaveBeenCalledTimes(2);
 // The previously qualified signed build is still catalogued but cannot
 // downgrade the current generation even when the old build remains signed.
 expect((await start(await pub("downgrade"),{...renew,operation_id:op(),delegation_id:"older-approved-build"},
  {...project,build})).status).toBe(403);
 // Withdraw the authority after challenge construction for a fresh ingest:
 // even a genuine same-build assertion then cannot advance the saved counter.
 const finalDelegation={...renew,operation_id:op(),delegation_id:"must-not-resurrect-project"};
 const pending=await start(await pub("revoke"),finalDelegation);
 expect(pending.status).toBe(200);
 const late=await makeAssertion(await pending.json() as Record<string,unknown>,newer,category,2,finalDelegation);
 if(mac)expect((await roleStatus(await statusBody(newer,String(winning.challenge.publication_operation_id)))).status).toBe(200);
 await db.prepare("INSERT INTO apple_project_push_release_revoked_authorities(authority) VALUES(?)").bind(authority).run();
 if(mac)expect((await roleStatus(await statusBody(newer,String(winning.challenge.publication_operation_id)))).status).toBe(403);

 expect((await register(late)).status).toBeGreaterThanOrEqual(400);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first()).toEqual({apple_counter:1});
 expect((await run(post("/v1/push/surface/event",{...coordinate(registration()),event:"widget_reload"},renewedBearer))).status).toBe(403);
 expect((await run(post("/v1/push/surface/register",{...tokenRegistration,operation_id:op(),revision:2},renewedBearer))).status).toBe(403);
 const retained=await run(post("/v1/push/surface/status",coordinate(registration()),renewedBearer));
 expect(retained.status).toBe(200);
 expect(await retained.json()).toMatchObject({state:"revoked"});
 expect(await db.prepare("SELECT ciphertext,nonce,state FROM surface_push_targets").first())
  .toEqual({ciphertext:null,nonce:null,state:"revoked"});
 expect(provider).toHaveBeenCalledTimes(2);
},12_000);

it("keeps TestFlight and development WidgetKit routes available on the same relay", async () => {
 const testFlight = structuredClone(declaration);
 testFlight.policy.apns_environment = "production";
 const enrol = createInstallationSurfaceEnrol(config, () => true);
 const send = async (target: Enrolment) => enrol(post(installationEnrolPath, await enrolBody(target), credential.token));

 expect(config.APNS_ENVIRONMENT).toBe("sandbox");
 expect((await send(testFlight)).status).toBe(403);
 await db.prepare("UPDATE native_installation_first_key SET apple_assertion_policy_json=? WHERE operation_id=?")
  .bind(canonical({ profile: "host_wake_apple_assertion_properties_v2",
   app_identifier: installationNativePolicy.apple.app_identifier, bundle_version: "40600",
   launch_validation_category_b64: "AgAAAA==" }), receipt.operation_id).run();
 expect((await send(declaration)).status).toBe(403);
 expect((await send(testFlight)).status).toBe(200);
});

it("requires the saved Apple app identity to match the macOS WidgetKit role", async () => {
 const mac = structuredClone(declaration);
 mac.policy.platform = "macos";
 mac.policy.target = { ...mac.policy.target, app_bundle_id: "dev.djconnect.mac",
  extension_bundle_id: "dev.djconnect.mac.track-insight-widget" };
 const enrol = createInstallationSurfaceEnrol(config, () => true);
 const send = async (target: Enrolment) => enrol(post(installationEnrolPath, await enrolBody(target), credential.token));
 expect((await send(mac)).status).toBe(403);
 await db.prepare("UPDATE native_installation_first_key SET apple_assertion_policy_json=? WHERE operation_id=?")
  .bind(canonical({ profile: "host_wake_apple_assertion_properties_v2", app_identifier: macWidgetApplePolicy.app_identifier,
   bundle_version: macWidgetApplePolicy.minimum_bundle_version, launch_validation_category_b64: "AwAAAA==" }),
   receipt.operation_id).run();
 expect((await send(declaration)).status).toBe(403);
 const reply = await send(mac);
 expect(reply.status).toBe(200);
 expect(await reply.json()).toMatchObject({ success: true, state: "enrolled" });
});

it("admits only the exact native Watch identity and Smart Stack target for the Watch WidgetKit role", async () => {
 const watch = structuredClone(declaration);
 watch.policy.platform = "watchos";
 watch.policy.target = { app_bundle_id: "dev.djconnect.ios.watch",
  extension_bundle_id: "dev.djconnect.ios.watch.complications", widget_kind: "DJConnectComplication" };
 const enrol = createInstallationSurfaceEnrol(config, () => true);
 const send = async (target: Enrolment) => enrol(post(installationEnrolPath, await enrolBody(target), credential.token));
 expect((await send(watch)).status).toBe(403); // iPhone App Attest cannot authorize the Watch.
 await db.prepare("UPDATE native_installation_first_key SET apple_assertion_policy_json=? WHERE operation_id=?")
  .bind(canonical({ profile: "host_wake_apple_assertion_properties_v2", app_identifier: watchWidgetApplePolicy.app_identifier,
   bundle_version: "40600", launch_validation_category_b64: "AwAAAA==" }), receipt.operation_id).run();
 expect((await send(declaration)).status).toBe(403);
 for (const target of [
  { extension_bundle_id: "dev.djconnect.ios.watch.track-insight-widget" },
  { widget_kind: "DJConnectSessionWidget" },
 ]) {
  const wrong = structuredClone(watch);
  Object.assign(wrong.policy.target, target);
  expect((await send(wrong)).status).toBe(403);
 }
 const reply = await send(watch);
 expect(reply.status).toBe(200);
 expect(await reply.json()).toMatchObject({ success: true, state: "enrolled" });
});

it("binds a real P256 signed role acknowledgement to exact original native/policy fields and forbids replay transfer", async () => {
 const ack = await enrolled();
 expect(ack).toMatchObject({ contract_version: 1, success: true, state: "enrolled", replayed: false,
  delegation_id: declaration.delegation_id, enrol_operation_id: declaration.operation_id,
  install_credential_id: credential.id, native_operation_id: receipt.operation_id,
  native_api_installation_id: receipt.api_installation_id, native_registry_generation: receipt.registry_generation,
  expires_at_ms: declaration.policy.original_grant_expires_at_ms });
 expect(ack.enrolment_sha256).toBe(await bytesHash(installationEnrolSigningBytes(receipt, declaration).buffer));
 expect((await createInstallationSurfaceEnrol(config, () => true)(post(installationEnrolPath,
  await enrolBody(), credential.token))).status).toBe(202);
});
it("does not equate first-key SPKI digest with Surface key/pair binding dialects", async () => {
 const ack = await enrolled();
 expect(ack.key_thumbprint).not.toBe(receipt.core_key_thumbprint);
 expect(declaration.device_binding).not.toBe(original.device_binding);
 expect(await db.prepare("SELECT count(*) AS n FROM native_installation_live_delegations").first("n")).toBe(1);
});
it("one actual native first-key winner cannot multiply initial role grants with new operation/delegation IDs", async () => {
 await enrolled();
 const extra = {...declaration, operation_id: op(), delegation_id: "second-initial-role"};
 expect((await createInstallationSurfaceEnrol(config, () => true)(post(installationEnrolPath,
  await enrolBody(extra), credential.token))).status).toBe(409);
 expect(await db.prepare("SELECT count(*) FROM native_installation_surface_bindings").first("count(*)")).toBe(1);
 expect(await db.prepare("SELECT count(*) FROM surface_push_delegations").first("count(*)")).toBe(1);
 expect(await db.prepare("SELECT count(*) FROM surface_push_capabilities").first("count(*)")).toBe(0);
});
it("rejects another credential with the same HA ID, modified receipt, wrong signature and substituted native target", async () => {
 const handler = createInstallationSurfaceEnrol(config, () => true);
 expect((await handler(post(installationEnrolPath, await enrolBody(), other.token))).status).toBe(403);
 expect((await handler(post(installationEnrolPath, await enrolBody(declaration, { ...receipt, registry_generation: "forged" }), credential.token))).status).toBe(403);
 const body = await enrolBody(); body.signature = "A".repeat(86);
 expect((await handler(post(installationEnrolPath, body, credential.token))).status).toBe(403);
 const wrong = { ...declaration, policy: { ...declaration.policy,
  target: { ...declaration.policy.target, widget_kind: "OtherKind" } } };
 expect((await handler(post(installationEnrolPath, await enrolBody(wrong), credential.token))).status).toBe(403);
 expect(await db.prepare("SELECT count(*) AS n FROM native_installation_surface_bindings").first("n")).toBe(0);
});
it("binds a production widget role to a production Apple assertion policy", async () => {
 const next = {...declaration, policy:{...declaration.policy, apns_environment:"production" as const}};
 const handler = createInstallationSurfaceEnrol(config, () => true);
 const request = await enrolBody(next);
 expect((await handler(post(installationEnrolPath, request, credential.token))).status).toBe(403);
 expect(await db.prepare("SELECT count(*) n FROM native_installation_surface_bindings").first("n")).toBe(0);
 await db.prepare(`UPDATE native_installation_first_key SET apple_assertion_policy_json=
  json_set(apple_assertion_policy_json,'$.launch_validation_category_b64','AgAAAA==') WHERE credential_id=?`)
  .bind(credential.id).run();
 expect((await handler(post(installationEnrolPath, request, credential.token))).status).toBe(200);
});
it("distinguishes initial native challenge expiry from the genuinely acknowledged original role expiry", async () => {
 await enrolled();
 await db.prepare("UPDATE native_installation_first_key SET expires_at_ms=1 WHERE credential_id=?").bind(credential.id).run();
 expect(await db.prepare("SELECT count(*) AS n FROM native_installation_live_delegations").first("n")).toBe(1);
 const fresh = { ...declaration, operation_id: op(), delegation_id: "cannot-new-enrol-from-expired-first-win" };
 expect((await createInstallationSurfaceEnrol(config, () => true)(post(installationEnrolPath,
  await enrolBody(fresh), credential.token))).status).toBe(403);
});
it("credential revocation closes issued native role provenance and preserves scoped negative issuer management", async () => {
 await enrolled();
 const service = createInstallationSurfaceService({ env: config });
 expect((await service(await signed("challenge"))).status).toBe(200);
 await db.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
 expect(await db.prepare("SELECT count(*) AS n FROM native_installation_live_delegations").first("n")).toBe(0);
 expect((await service(await signed("challenge"))).status).toBe(403);
 expect((await service(await signed("withdraw"))).status).toBe(200);
});
it("composes native role, purpose credential, encrypted widget registration and content-free provider send", async () => {
 const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, {status: 200}));
 const service = createInstallationSurfaceService({env: config, fetcher});
 const bearer = await issued(service), value = registration();
 expect((await service(post("/v1/push/surface/register", value, bearer))).status).toBe(200);
 const target = await db.prepare("SELECT ciphertext,nonce FROM surface_push_targets").first<Record<string, unknown>>();
 expect(target?.ciphertext).toBeTypeOf("string");
 expect(JSON.stringify(target)).not.toContain(value.apns_token);
 expect((await service(post("/v1/push/surface/event", {...coordinate(value), event: "widget_reload"}, bearer))).status).toBe(200);
 expect(fetcher).toHaveBeenCalledTimes(1);
 const [, init] = fetcher.mock.calls[0]!;
 expect(init?.headers).toMatchObject({"apns-topic": "dev.djconnect.ios.push-type.widgets", "apns-push-type": "widgets"});
 expect(JSON.parse(String(init?.body))).toEqual({aps: {"content-changed": true}});
});
it.each(["withdraw", "retire", "rotate"])("actual %s provenance closes an already issued credential and scrubs its token", async closure => {
 const fetcher = vi.fn<typeof fetch>();
 const service = createInstallationSurfaceService({env: config, fetcher});
 const bearer = await issued(service), value = registration();
 expect((await service(post("/v1/push/surface/register", value, bearer))).status).toBe(200);
 if (closure === "withdraw") {
  expect((await createInstallationPublisher(db, origin, () => true)(post("/v1/push/native/installation/publisher/withdraw",
   {contract_version: 1, pair_binding: original.pair_binding, consent_revision: 1}, credential.token))).status).toBe(200);
 } else if (closure === "retire") {
  const {createInstallationFirstKey} = await import("../src/native-push/installation-first-key");
  const event = {...original, install_credential_id: credential.id, request_expires_at_ms: receipt.expires_at_ms,
   api_audience: "djc-native-push/1", event_id: receipt.operation_id};
  expect((await createInstallationFirstKey(db, origin, () => true, installationNativePolicy)(
   post("/v1/push/native/key/retire", event, credential.token))).status).toBe(200);
 } else await db.prepare("UPDATE install_tokens SET token_hash=? WHERE id=?").bind("a".repeat(64), credential.id).run();
 expect((await service(post("/v1/push/surface/event", {...coordinate(value), event: "widget_reload"}, bearer))).status).toBe(403);
 expect(fetcher).not.toHaveBeenCalled();
 expect(await db.prepare("SELECT ciphertext FROM surface_push_targets").first("ciphertext")).toBeNull();
 expect((await service(post("/v1/push/surface/revoke", coordinate(value), bearer))).status).toBe(200);
});
it("credential rotation during provider authorization prevents the actual outbound call", async () => {
 const fetcher = vi.fn<typeof fetch>();
 const service = createInstallationSurfaceService({env: {...config, APNS_KEY_ID:"FRESHKEY02"}, fetcher});
 const bearer = await issued(service), value = registration();
 expect((await service(post("/v1/push/surface/register", value, bearer))).status).toBe(200);
 const originalSign = crypto.subtle.sign.bind(crypto.subtle);
 vi.spyOn(crypto.subtle, "sign").mockImplementation(async (...args) => {
  await db.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  return originalSign(...args);
 });
 const result = await service(post("/v1/push/surface/event", {...coordinate(value), event: "widget_reload"}, bearer));
 expect(result.status).toBeGreaterThanOrEqual(400);
 expect(fetcher).not.toHaveBeenCalled();
 expect(await db.prepare("SELECT outcome FROM surface_push_operations WHERE kind='event'").first("outcome")).toBe("not_sent");
});
it("a Surface delegation without native provenance cannot fall back to operator or install bearer admission", async () => {
 await enrolled();
 await db.prepare("DELETE FROM native_installation_surface_bindings").run();
 const service = createInstallationSurfaceService({env: config});
 expect((await service(await signed("challenge"))).status).toBe(403);
 expect((await service(post("/v1/push/surface/register", registration(), credential.token))).status).toBe(401);
 expect(await db.prepare("SELECT count(*) FROM surface_push_capabilities").first("count(*)")).toBe(0);
});
it("credential withdrawal during native role signature verification cannot publish a winning ACK", async () => {
 const body = await enrolBody();
 const verify = crypto.subtle.verify.bind(crypto.subtle);
 vi.spyOn(crypto.subtle, "verify").mockImplementation(async (...args) => {
  await db.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  return verify(...args);
 });
 const result = await createInstallationSurfaceEnrol(config, () => true)(post(installationEnrolPath, body, credential.token));
 expect(result.status).toBeGreaterThanOrEqual(400);
 expect(await db.prepare("SELECT count(*) FROM native_installation_surface_bindings").first("count(*)")).toBe(0);
 expect(await db.prepare("SELECT count(*) FROM native_installation_live_delegations").first("count(*)")).toBe(0);
});

async function reauthorizationPrepared(renew = false) {
 await enrolled();
 const apple = await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]) as CryptoKeyPair;
 const applePoint = await crypto.subtle.exportKey("raw",apple.publicKey);
 const appleID = base64Encode(new Uint8Array(await crypto.subtle.digest("SHA-256",applePoint)));
 // Explicit synthetic saved-verifier metadata boundary. This test produces
 // actual ECDSA assertions and SQL counters, never actual Apple enrollment.
 await db.prepare(`UPDATE native_installation_first_key SET apple_key_id_b64=?,apple_public_key_spki_b64=?,
  apple_assertion_policy_json=?,apple_counter=0,apple_evidence_expires_at_ms=?,apple_status_expires_at_ms=?`)
  .bind(appleID,base64Encode(new Uint8Array(await crypto.subtle.exportKey("spki",apple.publicKey))),
   canonical({profile:"host_wake_apple_assertion_properties_v2",app_identifier:installationNativePolicy.apple.app_identifier,
    bundle_version:installationNativePolicy.apple.minimum_bundle_version,launch_validation_category_b64:"AwAAAA=="}),
   Date.now()+240000,Date.now()+240000).run();
 const publisher=createInstallationPublisher(db,origin,()=>true);
 if (!renew) {
  expect((await publisher(post("/v1/push/native/installation/publisher/withdraw",
   {contract_version:1,pair_binding:original.pair_binding,consent_revision:2},credential.token))).status).toBe(200);
 }
 const publication={...original,install_credential_id:credential.id,operation_id:"new-consent-original",
  request_expires_at_ms:Date.now()+120000,consent_revision:renew ? 1 : 3};
 expect((await publisher(post("/v1/push/native/installation/publisher/operation",publication,credential.token))).status).toBe(200);
 const next={...declaration,operation_id:op(),delegation_id:"reauthorized-widget-role"};
 const signature=base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,
  reauthorizationSigningBytes("challenge",receipt,publication.operation_id,next)));
 const handler=createInstallationReauthorization(config,()=>true);
 const challengeResponse=await handler(post(reauthorizationPrefix+"challenge",{contract_version:1,first_key_receipt:receipt,
  publication_operation_id:publication.operation_id,delegation:next,signature},credential.token));
 const challenge=await challengeResponse.json() as Record<string,unknown>;
 expect(challengeResponse.status,JSON.stringify(challenge)).toBe(200);
 async function assertion(counter=1,selectedChallenge=challenge,selectedDelegation=next, build="40547") {
  const props=cbor.encode(new Map<string,unknown>([["apple_bundle_version_01",build],
   ["apple_validation_category_01",Buffer.from([3,0,0,0])]]));
  const auth=new Uint8Array(37+props.length);
  auth.set(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(installationNativePolicy.apple.app_identifier))));
  auth[32]=0xc0;new DataView(auth.buffer).setUint32(33,counter,false);auth.set(props,37);
  const clientHash=new Uint8Array(await crypto.subtle.digest("SHA-256",reauthorizationSigningBytes("register",receipt,selectedChallenge,selectedDelegation)));
  const combined=new Uint8Array(auth.length+clientHash.length);combined.set(auth);combined.set(clientHash,auth.length);
  const nonce=await crypto.subtle.digest("SHA-256",combined);
  const raw=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},apple.privateKey,nonce);
  const proof=base64Encode(new Uint8Array(cbor.encode(new Map([["signature",Buffer.from(pki.createCMSECDSASignature(raw))],
   ["authenticatorData",Buffer.from(auth)]]))));
  return {contract_version:1,challenge:selectedChallenge,first_key_receipt:receipt,delegation:selectedDelegation,
   apple_proof:{kind:"assertion",key_id_b64:appleID,proof_b64:proof}};
 }
 return {handler,challenge,next,assertion,publication};
}
it("ON/OFF/ON uses one real saved-key signature and counter CAS for a separate role without reopening first trust",async()=>{
 const x=await reauthorizationPrepared(),body=await x.assertion();
 const response=await x.handler(post(reauthorizationPrefix+"register",body,credential.token));
 const ack=await response.json();
 expect(response.status,JSON.stringify(ack)).toBe(200);
 expect(ack).toMatchObject({success:true,replayed:false,native_operation_id:receipt.operation_id,
  publication_operation_id:x.publication.operation_id,reauthorization_challenge_id:x.challenge.challenge_id,
  delegation_id:x.next.delegation_id});
 expect((ack as {enrolment_sha256:string}).enrolment_sha256).toBe(await bytesHash(
  reauthorizationSigningBytes("challenge",receipt,x.publication.operation_id,x.next).buffer));
 expect(await db.prepare("SELECT count(*) FROM native_installation_first_key").first("count(*)")).toBe(1);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first("apple_counter")).toBe(1);
 expect(await db.prepare("SELECT count(*) FROM native_installation_live_delegations").first("count(*)")).toBe(1);
 expect(await db.prepare("SELECT revoked_at FROM surface_push_delegations WHERE id=?").bind(declaration.delegation_id).first("revoked_at")).not.toBeNull();
 expect((await x.handler(post(reauthorizationPrefix+"register",body,credential.token))).status).toBe(409);
 const fetcher=vi.fn<typeof fetch>().mockResolvedValue(new Response(null,{status:200}));
 const service=createInstallationSurfaceService({env:config,fetcher});
 const challengeRequest=await signed("challenge",{delegation_id:x.next.delegation_id});
 const payload=(await challengeRequest.clone().json() as {payload:Statement}).payload;
 const issuedChallenge=await service(challengeRequest);
 expect(issuedChallenge.status).toBe(200);
 const c=await issuedChallenge.json() as {challenge_id:string;nonce:string;scope_digest:string};
 const statement={...payload,action:"issue",challenge_id:c.challenge_id,nonce:c.nonce,scope_digest:c.scope_digest} as Statement;
 const purpose=await service(post(ISSUER_PREFIX+"issue",{payload:statement,signature:base64Url(await crypto.subtle.sign(
  {name:"ECDSA",hash:"SHA-256"},key.privateKey,signingBytes(ISSUER_PREFIX+"issue",statement)))}));
 expect(purpose.status).toBe(200);
 const {credential:bearer}=await purpose.json() as {credential:string},value=registration();
 expect((await service(post("/v1/push/surface/register",value,bearer))).status).toBe(200);
 expect((await service(post("/v1/push/surface/event",{...coordinate(value),event:"widget_reload"},bearer))).status).toBe(200);
 expect(fetcher).toHaveBeenCalledTimes(1);
});
it("a future signed build renews the Widget role under the same device consent and withdrawal closes both roles",async()=>{
 const x=await reauthorizationPrepared(true);
 const proof=await x.assertion(1,x.challenge,x.next,"51002");
 const response=await x.handler(post(reauthorizationPrefix+"register",proof,credential.token));
 expect(response.status).toBe(200);
 expect(await db.prepare("SELECT consent_revision FROM native_installation_surface_bindings ORDER BY consent_revision").all())
  .toMatchObject({results:[{consent_revision:1},{consent_revision:1}]});
 const publisher=createInstallationPublisher(db,origin,()=>true);
 expect((await publisher(post("/v1/push/native/installation/publisher/withdraw",
  {contract_version:1,pair_binding:original.pair_binding,consent_revision:2},credential.token))).status).toBe(200);
 expect(await db.prepare("SELECT count(*) FROM native_installation_live_delegations").first("count(*)")).toBe(0);
});

it.each(["withdraw","rotate","retire"])("reauthorization cannot win after actual %s during assertion verification",async closure=>{
 const x=await reauthorizationPrepared(),body=await x.assertion();
 const verify=crypto.subtle.verify.bind(crypto.subtle);
 vi.spyOn(crypto.subtle,"verify").mockImplementation(async(...args)=>{
  if(closure==="withdraw") await createInstallationPublisher(db,origin,()=>true)(post("/v1/push/native/installation/publisher/withdraw",
   {contract_version:1,pair_binding:original.pair_binding,consent_revision:4},credential.token));
  else if(closure==="rotate") await db.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  else await db.prepare("INSERT INTO native_installation_key_retirements(credential_id,pair_binding) VALUES(?,?)")
   .bind(credential.id,original.pair_binding).run(); // Explicit same storage-boundary retired-pair fixture.
  return verify(...args);
 });
 const result=await x.handler(post(reauthorizationPrefix+"register",body,credential.token));
 expect(result.status).toBeGreaterThanOrEqual(400);
 expect(await db.prepare("SELECT count(*) FROM native_installation_live_delegations").first("count(*)")).toBe(0);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first("apple_counter")).toBe(0);
 expect(await db.prepare("SELECT outcome FROM native_installation_role_challenges").first("outcome")).toBe("unknown");
});
it("stale assertion counters consume no native key and never reopen their claimed role challenge",async()=>{
 const x=await reauthorizationPrepared();
 expect((await x.handler(post(reauthorizationPrefix+"register",await x.assertion(0),credential.token))).status).toBe(403);
 expect((await x.handler(post(reauthorizationPrefix+"register",await x.assertion(1),credential.token))).status).toBe(409);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first("apple_counter")).toBe(0);
});
it("an original receipt without actual saved verifier metadata cannot reauthorize",async()=>{
 const x=await reauthorizationPrepared();
 await db.prepare("UPDATE native_installation_first_key SET apple_key_id_b64=NULL").run();
 expect((await x.handler(post(reauthorizationPrefix+"register",await x.assertion(),credential.token))).status).toBe(403);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first("apple_counter")).toBe(0);
});
it("two distinct actual role challenges sharing one native key serialize at its global actual counter CAS",async()=>{
 const x=await reauthorizationPrepared();
 const publication={...x.publication,operation_id:"second-consent-original",consent_revision:4};
 expect((await createInstallationPublisher(db,origin,()=>true)(post("/v1/push/native/installation/publisher/operation",publication,credential.token))).status).toBe(200);
 const next={...x.next,operation_id:op(),delegation_id:"competing-reauthorization"};
 const signature=base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,
  reauthorizationSigningBytes("challenge",receipt,publication.operation_id,next)));
 const response=await x.handler(post(reauthorizationPrefix+"challenge",{contract_version:1,first_key_receipt:receipt,
  publication_operation_id:publication.operation_id,delegation:next,signature},credential.token));
 expect(response.status).toBe(200);
 const challenge=await response.json() as Record<string,unknown>;
 const one=await x.assertion(1),two=await x.assertion(1,challenge,next);
 const results=await Promise.all([x.handler(post(reauthorizationPrefix+"register",one,credential.token)),
  x.handler(post(reauthorizationPrefix+"register",two,credential.token))]);
 expect(results.map(result=>result.status).sort()).toEqual([200,409]);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first("apple_counter")).toBe(1);
 expect(await db.prepare("SELECT count(*) FROM native_installation_surface_bindings WHERE admission_kind='reauthorization'").first("count(*)")).toBe(1);
});
it("another genuine credential sharing an HA ID cannot consume or authorize the original native challenge",async()=>{
 const x=await reauthorizationPrepared(),body=await x.assertion();
 expect((await x.handler(post(reauthorizationPrefix+"register",body,other.token))).status).toBe(403);
 expect(await db.prepare("SELECT outcome FROM native_installation_role_challenges").first("outcome")).toBe("pending");
 expect((await x.handler(post(reauthorizationPrefix+"register",body,credential.token))).status).toBe(200);
});
it("a changed original declaration cannot consume the saved role challenge or substitute its target",async()=>{
 const x=await reauthorizationPrepared(),body=await x.assertion();
 const forged={...body,delegation:{...body.delegation,source_binding:"a".repeat(64)}};
 expect((await x.handler(post(reauthorizationPrefix+"register",forged,credential.token))).status).toBe(409);
 expect(await db.prepare("SELECT outcome FROM native_installation_role_challenges").first("outcome")).toBe("pending");
 expect((await x.handler(post(reauthorizationPrefix+"register",body,credential.token))).status).toBe(200);
});
it("does not advance the saved counter when a signed assertion reports an older unsupported build", async () => {
 const prepared = await reauthorizationPrepared();
 const body = await prepared.assertion(1, prepared.challenge, prepared.next, "40532");
 const response = await prepared.handler(post(reauthorizationPrefix+"register",body,credential.token));
 expect(response.status).toBe(403);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first("apple_counter")).toBe(0);
});
it("initial role cannot promote an old receipt missing genuine native metadata or overrun its actual evidence deadline",async()=>{
 await db.prepare("UPDATE native_installation_first_key SET apple_status_expires_at_ms=?").bind(Date.now()+30000).run();
 expect((await createInstallationSurfaceEnrol(config,()=>true)(post(installationEnrolPath,await enrolBody(),credential.token))).status).toBe(403);
 await db.prepare("UPDATE native_installation_first_key SET apple_status_expires_at_ms=?,apple_key_id_b64=NULL").bind(Date.now()+240000).run();
 expect((await createInstallationSurfaceEnrol(config,()=>true)(post(installationEnrolPath,await enrolBody(),credential.token))).status).toBe(403);
 expect(await db.prepare("SELECT count(*) FROM native_installation_surface_bindings").first("count(*)")).toBe(0);
});
it.each([0.5,-1,4294967296,"invalid-counter"])("corrupt saved counter %s remains unavailable and is never normalized by a genuine assertion",async corrupted=>{
 const x=await reauthorizationPrepared(),body=await x.assertion(1);
 await db.prepare("UPDATE native_installation_first_key SET apple_counter=?").bind(corrupted).run();
 expect((await x.handler(post(reauthorizationPrefix+"register",body,credential.token))).status).toBeGreaterThanOrEqual(400);
 expect(await db.prepare("SELECT apple_counter FROM native_installation_first_key").first("apple_counter")).toBe(corrupted);
 expect(await db.prepare("SELECT count(*) FROM native_installation_surface_bindings WHERE admission_kind='reauthorization'").first("count(*)")).toBe(0);
});

it("MODEL historical40532 storage cannot become a new40533 initial role",async()=>{
 await db.prepare("UPDATE native_installation_first_key SET policy_id=?,apple_assertion_policy_json=?")
  .bind("ios-native-push-development-40532/1",canonical({profile:"host_wake_apple_assertion_properties_v2",
   app_identifier:installationNativePolicy.apple.app_identifier,bundle_version:"40532",
   launch_validation_category_b64:"AwAAAA=="})).run();
 const response=await createInstallationSurfaceEnrol(config,()=>true)(post(installationEnrolPath,await enrolBody(),credential.token));
 expect(response.status).toBe(403);
 expect(await db.prepare("SELECT count(*) FROM native_installation_surface_bindings").first("count(*)")).toBe(0);
 expect(await db.prepare("SELECT policy_id FROM native_installation_first_key").first("policy_id")).toBe("ios-native-push-development-40532/1");
});
it("MODEL historical40532 key stays closed on fresh-consent reauthorization without counter/key relabel",async()=>{
 await db.prepare("UPDATE native_installation_first_key SET policy_id=?").bind("ios-native-push-development-40532/1").run();
 const publication={...original,install_credential_id:credential.id,operation_id:"old-policy-new-consent",
  request_expires_at_ms:Date.now()+120000,consent_revision:3};
 const publisher=createInstallationPublisher(db,origin,()=>true);
 expect((await publisher(post("/v1/push/native/installation/publisher/operation",publication,credential.token))).status).toBe(200);
 const next={...declaration,operation_id:op(),delegation_id:"old-policy-must-not-upgrade"};
 const signature=base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,
  reauthorizationSigningBytes("challenge",receipt,publication.operation_id,next)));
 const response=await createInstallationReauthorization(config,()=>true)(post(reauthorizationPrefix+"challenge",
  {contract_version:1,first_key_receipt:receipt,publication_operation_id:publication.operation_id,delegation:next,signature},credential.token));
 expect(response.status).toBe(403);
 const row=await db.prepare("SELECT policy_id,apple_counter FROM native_installation_first_key").first<{policy_id:string;apple_counter:number}>();
 expect(row).toEqual({policy_id:"ios-native-push-development-40532/1",apple_counter:0});
 expect(await db.prepare("SELECT count(*) FROM native_installation_surface_bindings").first("count(*)")).toBe(0);
});

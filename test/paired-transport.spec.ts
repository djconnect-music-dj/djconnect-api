import { createExecutionContext, env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import * as appleEvidence from "../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import worker from "../src/index";
import distributionSchema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import macDistributionSchema from "../migrations/0037_ordinary_macos_alert_distributions.sql?raw";
import pairedSchema from "../migrations/0027_native_paired_transport.sql?raw";
import renewalSchema from "../migrations/0036_paired_transport_apple_status.sql?raw";
import { base64Encode, base64Url, sha256Hex } from "../src/crypto";
import { issueInstallToken } from "../src/repositories/installTokens";
import { canonical } from "../src/surface-push/wire";
import { createPairedTransportEnrollment, pairedTransportPrefix, pairedTransportRecoveryBytes, pairedTransportRenewalBytes, pairedTransportSigningBytes } from "../src/native-push/paired-transport";
import {nativeMacAttestationProfile,ordinaryPairedMacDistributionSQL,selectOrdinaryMacSignedDistribution} from "../src/native-push/ordinary-mac-distribution";
import { dispatchNativeInstallationRequest } from "../src/native-push/installation-dispatch";

const handler = createPairedTransportEnrollment(env.DB, () => true);
const macHandler = createPairedTransportEnrollment(env.DB, () => true, true);
const signatureAlgorithm = {name: "ECDSA", hash: "SHA-256"};
let core: CryptoKeyPair;
let credential: Awaited<ReturnType<typeof issueInstallToken>>;
let original: Record<string, unknown>;

function post(action: string, value: unknown, token = credential.token, statusVersion?: string, serve = handler) {
 const headers = new Headers({authorization: "Bearer " + token, "content-type": "application/json"});
 if (statusVersion) headers.set("X-DJConnect-Paired-Transport-Status", statusVersion);
 return serve(new Request("https://api.djconnect.dev" + pairedTransportPrefix + action, {
  method: "POST", headers, body: canonical(value),
 }));
}

async function signedRegister(challenge: unknown, supplied = original) {
 const transcript = pairedTransportSigningBytes(challenge, supplied);
 const signature = await crypto.subtle.sign(signatureAlgorithm, core.privateKey, transcript);
 return {version: 1, operation_id: original.operation_id, core_public_key_spki_b64: base64Encode(
  await crypto.subtle.exportKey("spki", core.publicKey)), core_signature_b64url: base64Url(signature),
  apple_proof: {key_id_b64: btoa("0".repeat(32)), proof_b64: "AA=="}};
}

describe("Neutral paired transport enrollment, without Widget state", () => {
 beforeAll(async () => {
  for (const sql of [installSchema, distributionSchema, pairedSchema, renewalSchema, macDistributionSchema]) {
   for (const statement of sql.replace(/^--.*$/gm, "").split(";").map(part => part.trim()).filter(Boolean))
    await env.DB.prepare(statement).run();
  }
 });
 beforeEach(async () => {
  await env.DB.batch([env.DB.prepare("DELETE FROM native_paired_transport_originals"), env.DB.prepare("DELETE FROM install_tokens")]);
  await env.DB.prepare("DELETE FROM ordinary_host_wake_distributions").run();
  await env.DB.prepare("DELETE FROM ordinary_macos_alert_distributions").run();
  for (const [run,environment,distribution,entitlement] of [["101","sandbox","development","development"],
   ["102","production","testflight","production"]]) {
   const receipt=canonical({schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
    signed_team_id:"ZEML4LPXH4",signed_bundle_build:"90111",candidate_sha:"c".repeat(40),signed_artifact_sha256:"d".repeat(64),
    distribution,aps_environment_entitlement:entitlement,app_attest_environment_entitlement:entitlement,device_families:[1,2]});
   await env.DB.prepare("INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
    .bind(run,"1","c".repeat(40),"dev.djconnect.ios","90111","ZEML4LPXH4",distribution,environment,"d".repeat(64),await sha256Hex(receipt),receipt,1,1).run();
  }
  credential = await issueInstallToken(env.DB, {ha_install_id: "fixture-install"});
  core = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, true, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", core.publicKey);
  const fingerprint = new Uint8Array(await crypto.subtle.digest("SHA-256", spki)).toHex();
  original = {version: 1, operation_id: "fixture-operation", pairing_generation: "fixture-generation",
   pair_binding: "a".repeat(64), owner_binding: "b".repeat(64), device_binding: "c".repeat(64), core_key_thumbprint: fingerprint, client_type: "ios", apns_environment: "sandbox"};
 });

 it("uses the selected Worker configuration and requires an applicable protected catalog", async () => {
  const request = (action: string, value: unknown, token = credential.token) => new Request("https://api.djconnect.dev" + pairedTransportPrefix + action, {
   method: "POST", headers: {authorization: "Bearer " + token, "content-type": "application/json"}, body: canonical(value),
  });
  const root = (action: string, value: unknown, token = credential.token) =>
   worker.fetch(request(action,value,token),env,createExecutionContext());
  const disabled = await dispatchNativeInstallationRequest(request("challenge",original),
   {...env,NATIVE_PAIRED_TRANSPORT_ENABLED:"0"});
  expect(disabled?.status).toBe(503);
  expect(disabled?.headers.get("cache-control")).toBe("no-store");
  expect((await root("challenge",original,"invalid")).status).toBe(401);
  expect((await root("challenge",{...original,client_type:"macos"})).status).toBe(503);
  await env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=1 WHERE apns_environment='sandbox'").run();
  expect((await root("challenge",original)).status).toBe(503);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM native_paired_transport_originals").first()).toEqual({n:0});
  await env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=0 WHERE apns_environment='sandbox'").run();
  const response = await root("challenge",original);
  expect(response.status).toBe(200);
  expect(await response.json()).toMatchObject({audience:"djconnect-installation-paired-transport",install_credential_id:credential.id});
  expect(await env.DB.prepare("SELECT receipt_json FROM native_paired_transport_originals").first()).toEqual({receipt_json:null});
 });

 it("refuses the retired exact v2 Mac receipt at challenge, catalog lookup and sender authority",async()=>{
  const profile=nativeMacAttestationProfile;
  const mac={...original,client_type:"macos",attestation_profile:profile};
  const evidence={schema_version:2,kind:"ordinary_mac_alert_signed_distribution_v2",
   candidate_sha:"545deabe87b5f4714ac77fa3209c4d38ef6c0957",signed_artifact_sha256:"d".repeat(64),
   signed_executable_sha256:"e".repeat(64),signed_bundle_id:"dev.djconnect.mac",signed_team_id:"ZEML4LPXH4",
   signed_bundle_build:"40589",distribution:"development",apns_environment:"sandbox",
   aps_environment_entitlement:"development",app_attest_environment_entitlement:null,
   mac_app_attest_opt_in:"CDhash",attestation_profile:profile};
  const raw=canonical(evidence),digest=await sha256Hex(raw);
  await env.DB.prepare("INSERT INTO ordinary_macos_alert_distributions VALUES(?,?,?,?,?,?,0)")
   .bind(digest,"201","1","40589",raw,
    canonical({manifest_id:"release-apple-internal-4.1.21-40589-mac-mini",target_device:"macmini",
     unsigned_artifact_sha256:"a".repeat(64)})).run();
  const request=(action:string,value:unknown)=>post(action,value,credential.token,undefined,macHandler);
  expect((await request("challenge",mac)).status).toBe(403);
  expect((await request("challenge",{...mac,client_type:"ios"})).status).toBe(403);
  expect((await request("challenge",{...mac,apns_environment:"production"})).status).toBe(403);
  const {attestation_profile:_,...legacy}=mac;
  expect((await request("challenge",legacy)).status).toBe(503);
  await expect(selectOrdinaryMacSignedDistribution(env.DB,"sandbox","40589",Date.now()+10000,Date.now,profile)).rejects.toThrow();
  await expect(selectOrdinaryMacSignedDistribution(env.DB,"sandbox","40589",Date.now()+10000)).rejects.toThrow();
  const candidate=await env.DB.prepare(`SELECT ${ordinaryPairedMacDistributionSQL} AS eligible
   FROM (SELECT ? AS original_json,? AS distribution_receipt_sha256) p`).bind(canonical(mac),digest).first();
  expect(candidate).toEqual({eligible:0});
  const fallback=await env.DB.prepare(`SELECT ${ordinaryPairedMacDistributionSQL} AS eligible
   FROM (SELECT ? AS original_json,? AS distribution_receipt_sha256) p`).bind(canonical(legacy),digest).first();
  expect(fallback).toEqual({eligible:0});
  expect(await env.DB.prepare("SELECT count(*) AS n FROM native_paired_transport_originals").first()).toEqual({n:0});

  // The excluded profile cannot poison ambiguity for an original v1 family.
  const {attestation_profile:ignored,...legacyFields}=evidence;
  const v1=canonical({...legacyFields,schema_version:1,kind:"ordinary_mac_alert_signed_distribution_v1",
   candidate_sha:"a".repeat(40),signed_bundle_build:"40587",app_attest_environment_entitlement:"development"});
  const v1Digest=await sha256Hex(v1);
  const conflictingV2=canonical({...evidence,signed_bundle_build:"40587"});
  await env.DB.prepare("INSERT INTO ordinary_macos_alert_distributions VALUES(?,?,?,?,?,?,0)")
   .bind(v1Digest,"202","1","40587",v1,canonical({unsigned_artifact_sha256:"a".repeat(64)})).run();
  await env.DB.prepare("INSERT INTO ordinary_macos_alert_distributions VALUES(?,?,?,?,?,?,0)")
   .bind(await sha256Hex(conflictingV2),"203","1","40587",conflictingV2,
    canonical({unsigned_artifact_sha256:"b".repeat(64)})).run();
  await expect(selectOrdinaryMacSignedDistribution(env.DB,"sandbox","40587",Date.now()+10000))
   .resolves.toMatchObject({signedEnvironmentReceiptSha256:v1Digest});
  expect((await request("challenge",legacy)).status).toBe(200);
 });

 it("does not enable consent or delivery with the shared transport configuration", async () => {
  for (const [path, error] of [
   ["/v1/push/native/installation/alerts/consent/challenge", "ordinary_alert_consent_unavailable"],
   ["/v1/push/ask-dj/outbound/ios/challenge", "ordinary_ask_dj_unavailable"],
   ["/v1/push/moments/outbound/ios/challenge", "moment_unavailable"],
   ["/v1/push/live-activity/ordinary/target/challenge", "live_activity_runtime_unavailable"],
  ]) {
   const response = await worker.fetch(new Request("https://api.djconnect.dev" + path, { method: "POST" }),
    {...env, ORDINARY_ALERT_CONSENT_ENABLED:"0", ORDINARY_ASK_DJ_ENABLED:"0",
     ORDINARY_MOMENTS_ENABLED:"0", ORDINARY_ACTIVITYKIT_ENABLED:"0"}, createExecutionContext());
   expect(response.status).toBe(503);
   expect(await response.json()).toMatchObject({error});
  }
 });

 it("issues only one challenge for the exact owning original without writing role or receipt", async () => {
  const first = await post("challenge", original);
  expect(first.status).toBe(200);
  const challenge = await first.json();
  expect(challenge).toMatchObject({audience: "djconnect-installation-paired-transport", ha_install_id: "fixture-install",
   install_credential_id: credential.id, operation_id: original.operation_id});
  expect(await (await post("challenge", original)).json()).toEqual(challenge);
  expect((await post("challenge", {...original, device_binding: "d".repeat(64)})).status).toBe(409);
  expect((await post("challenge", {...original, operation_id: "replacement"})).status).toBe(409);
  expect((await post("challenge", {...original, consent: true})).status).toBe(400);
  expect(await env.DB.prepare("SELECT receipt_json FROM native_paired_transport_originals").first()).toEqual({receipt_json: null});
 });

 it("requires distinct valid SHA-256/P1363 Core proof and native Apple attestation for the exact original", async () => {
  const challenge = await (await post("challenge", original)).json();
  let response = await post("register", await signedRegister(challenge, {...original, owner_binding: "d".repeat(64)}));
  expect(response.status).toBe(403);
  expect(await response.json()).toEqual({error: "native_transport_core_proof_required"});
  response = await post("register", await signedRegister(challenge));
  expect(response.status).toBe(403);
  expect(await response.json()).toEqual({error: "native_transport_apple_proof_required"});
  expect(await env.DB.prepare("SELECT receipt_json,apple_key_sha256 FROM native_paired_transport_originals").first())
   .toEqual({receipt_json: null, apple_key_sha256: null});
 });

 it("logs an Apple certificate-status failure without exposing the registration payload", async () => {
  const challenge = await (await post("challenge", original)).json();
  const proof = await signedRegister(challenge);
  const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
  const verifier = vi.spyOn(appleEvidence, "verifyAppleAttestationEvidence").mockRejectedValue(
   new appleEvidence.NativeReceiptStatusUnavailable("fixture-private-status-detail"));
  try {
   const response = await handler(new Request("https://api.djconnect.dev" + pairedTransportPrefix + "register", {
    method:"POST", headers:{authorization:"Bearer " + credential.token, "content-type":"application/json",
     "cf-ray":"1234567890abcdef-AMS", "X-DJConnect-Registration-Diagnostic":"1"}, body:canonical(proof),
   }));
   expect(response.status).toBe(503);
   expect(await response.json()).toEqual({error:"native_transport_unavailable"});
   expect(response.headers.get("X-DJConnect-Registration-Diagnostic")).toBe("apple_certificate_status");
   expect(warning.mock.calls).toEqual([[{
    event:"native_push_registration_failed", lane:"paired_transport", phase:"verify_apple_attestation",
    failure:"apple_certificate_status", httpStatus:503, relayRay:"1234567890abcdef-AMS",
   }]]);
   expect(await env.DB.prepare("SELECT receipt_json FROM native_paired_transport_originals").first())
    .toEqual({receipt_json:null});
   const ordinary = await post("register", proof);
   expect(ordinary.status).toBe(503);
   expect(ordinary.headers.has("X-DJConnect-Registration-Diagnostic")).toBe(false);
  } finally {
   verifier.mockRestore();
   warning.mockRestore();
  }
 });

 it("fences same-install credential substitutions, revocation and terminal retirement", async () => {
  const challenge = await (await post("challenge", original)).json();
  const registered = await signedRegister(challenge);
  const other = await issueInstallToken(env.DB, {ha_install_id: "fixture-install"});
  const retire = {version: 1, operation_id: original.operation_id, pair_binding: original.pair_binding};
  expect((await post("register", registered, other.token)).status).toBe(409);
  expect((await post("retire", retire, other.token)).status).toBe(409);
  expect((await post("retire", {...retire, pair_binding: "d".repeat(64)})).status).toBe(409);
  expect((await post("retire", retire)).status).toBe(200);
  expect((await post("retire", retire)).status).toBe(200);
  expect((await post("register", registered)).status).toBe(409);
  expect((await post("challenge", original)).status).toBe(409);
  await env.DB.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  expect((await post("retire", retire)).status).toBe(401);
 });

 it("can read back only the same previously recorded original without extending evidence", async () => {
  const challenge = await (await post("challenge", original)).json();
  const proof = await signedRegister(challenge);
  const recorded = {version: 1, state: "registered", operation_id: original.operation_id, evidence_expires_at_ms: Date.now()+60_000};
  // Fixture for the persisted state only. It simulates a lost HTTP reply, without
  // substituting a positive attestation verifier in the candidate.
  await env.DB.prepare(`UPDATE native_paired_transport_originals
   SET receipt_json=?,apple_key_sha256=?,evidence_expires_at_ms=?,challenge_expires_at_ms=?,
    distribution_receipt_sha256=(SELECT signed_receipt_sha256 FROM ordinary_host_wake_distributions WHERE run_id='101')`)
   .bind(canonical(recorded), await sha256Hex(proof.apple_proof.key_id_b64), recorded.evidence_expires_at_ms, Date.now()-1).run();
  const statusRequest = {version:1,operation_id:original.operation_id,pair_binding:original.pair_binding};
  const recovered = await post("register", proof);
  expect(recovered.status).toBe(200);
  expect(await recovered.json()).toEqual(recorded);
  expect(await (await post("status",statusRequest,credential.token,"2")).json()).toMatchObject({state:"registered"});
  expect((await post("register", {...proof, apple_proof: {...proof.apple_proof, key_id_b64: btoa("1".repeat(32))}})).status).toBe(409);
  expect((await post("challenge", original)).status).toBe(409);
  await env.DB.prepare("UPDATE native_paired_transport_originals SET evidence_expires_at_ms=?").bind(Date.now()-1).run();
  expect((await post("register", proof)).status).toBe(409);
  await env.DB.prepare("UPDATE native_paired_transport_originals SET evidence_expires_at_ms=?")
   .bind(recorded.evidence_expires_at_ms).run();
  await env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=1 WHERE run_id='101'").run();
  expect(await (await post("status",statusRequest,credential.token,"2")).json()).toMatchObject({state:"stale"});
  expect((await post("register", proof)).status).toBe(409);
 });

 it("requires the same Core key, live distribution and bounded Apple status before renewal", async () => {
  expect((await post("challenge",original)).status).toBe(200);
  const operation = original.operation_id as string;
  const binding = original.pair_binding as string;
  const initialExpiry = Date.now()+600_000;
  const hardExpiry = initialExpiry+600_000;
  const receipt = canonical({version:1,state:"registered",operation_id:operation,evidence_expires_at_ms:initialExpiry});
  const spki = base64Encode(await crypto.subtle.exportKey("spki",core.publicKey));
  await env.DB.prepare(`UPDATE native_paired_transport_originals
   SET receipt_json=?,core_public_spki=?,evidence_expires_at_ms=?,
    distribution_receipt_sha256=(SELECT signed_receipt_sha256 FROM ordinary_host_wake_distributions WHERE run_id='101')`)
   .bind(receipt,spki,initialExpiry).run();
  const select = {version:1,operation_id:operation,pair_binding:binding};
  const renewal = async (expiry:number,key=core.privateKey) => ({
   ...select,previous_evidence_expires_at_ms:expiry,core_signature_b64url:base64Url(
    await crypto.subtle.sign(signatureAlgorithm,key,pairedTransportRenewalBytes(operation,binding,expiry))),
  });
  const failureAt = async (input: unknown, phase: string, status = 409, token = credential.token) => {
   const warning = vi.spyOn(console,"warn").mockImplementation(() => {});
   try {
    const response = await post("renew",input,token);
    expect(response.status).toBe(status);
    expect(await response.json()).toEqual({error: status === 409 ? "native_transport_apple_renewal_unavailable" :
     status === 403 ? "native_transport_core_proof_required" : "native_transport_unavailable"});
    expect(response.headers.has("X-DJConnect-Registration-Diagnostic")).toBe(false);
    expect(warning.mock.calls).toEqual([[{
     event:"native_push_registration_failed", lane:"paired_transport", phase,
     failure: status === 503 ? "internal" : "rejected", httpStatus:status,
    }]]);
   } finally { warning.mockRestore(); }
  };
  await failureAt(await renewal(initialExpiry),"renewal_retained_apple_status");
  await env.DB.prepare(`INSERT INTO native_paired_transport_apple_status
   (credential_id,operation_id,first_receipt_json,issuer_b64,signer_b64,apple_evidence_expires_at_ms)
   VALUES(?,?,?,?,?,?)`).bind(credential.id,operation,receipt,"AA==","AA==",hardExpiry).run();
  const request = await renewal(initialExpiry);
  expect(await (await post("renew",request)).json()).toEqual({version:1,state:"registered",expires_at_ms:initialExpiry});
  const otherKey = await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
  await failureAt(await renewal(initialExpiry,otherKey.privateKey),"renewal_core_proof",403);
  const other = await issueInstallToken(env.DB,{ha_install_id:"fixture-install"});
  await failureAt(request,"renewal_current_pair",409,other.token);
  const expired = Date.now()-1;
  await env.DB.prepare("UPDATE native_paired_transport_originals SET evidence_expires_at_ms=?").bind(expired).run();
  const attempt = await renewal(expired);
  await failureAt(attempt,"renewal_certificate_status",503);
  await failureAt(attempt,"renewal_retry_snapshot");
  expect(await (await post("status",select)).json()).toEqual({version:1,state:"stale",expires_at_ms:expired});

  // The actual Apple kernel has its own signed-status tests. Here the
  // provider result isolates atomic pairing and expiry changes in D1.
  const reset = () => env.DB.prepare("UPDATE native_paired_transport_apple_status SET retry_after_ms=0").run();
  await reset();
  const refreshed = vi.spyOn(appleEvidence,"refreshAppleReceiptCertificateStatus");
  try {
   refreshed.mockResolvedValueOnce({checkedAt:Date.now(),expiresAt:expired});
   await failureAt(attempt,"renewal_expiry_advance");
   await reset();
   refreshed.mockImplementationOnce(async () => {
    await post("retire",select);
    return {checkedAt:Date.now(),expiresAt:hardExpiry+1};
   });
   await failureAt(attempt,"renewal_commit_fence");
   expect(await (await post("status",select)).json()).toEqual({version:1,state:"retired",expires_at_ms:expired});
   // Reset only the fixture to exercise a positive result on a paired row.
   await env.DB.prepare("UPDATE native_paired_transport_originals SET retired=0,retirement_reason=NULL").run();
   await reset();
   refreshed.mockResolvedValueOnce({checkedAt:Date.now(),expiresAt:hardExpiry+1});
   expect(await (await post("renew",attempt)).json()).toEqual({version:1,state:"registered",expires_at_ms:hardExpiry});
   expect(await (await post("status",select)).json()).toEqual({version:1,state:"registered",expires_at_ms:hardExpiry});
  } finally {
   refreshed.mockRestore();
  }
  expect(await env.DB.prepare("SELECT first_receipt_json FROM native_paired_transport_apple_status").first())
   .toEqual({first_receipt_json:receipt});
  await env.DB.prepare("UPDATE native_paired_transport_apple_status SET apple_evidence_expires_at_ms=?").bind(expired).run();
  await failureAt(attempt,"renewal_apple_evidence_expiry");
  await env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=1 WHERE run_id='101'").run();
  await failureAt(attempt,"renewal_current_catalog");
  await env.DB.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  expect((await post("renew",attempt)).status).toBe(401);
 });

 it("reports hard expiry only for the current unwithdrawn iPhone registration", async () => {
  expect((await post("challenge", original)).status).toBe(200);
  const operation = original.operation_id as string;
  const select = {version:1, operation_id:operation, pair_binding:original.pair_binding};
  const expired = Date.now()-1_000;
  const hardExpiry = Date.now()+60_000;
  const receipt = canonical({version:1,state:"registered",operation_id:operation,evidence_expires_at_ms:expired});
  await env.DB.prepare(`UPDATE native_paired_transport_originals
   SET receipt_json=?,evidence_expires_at_ms=?,
    distribution_receipt_sha256=(SELECT signed_receipt_sha256 FROM ordinary_host_wake_distributions WHERE run_id='101')
   WHERE operation_id=?`).bind(receipt,expired,operation).run();
  const state = async (version?: string, selection = select, token = credential.token) =>
   (await (await post("status",selection,token,version)).json() as {state:string}).state;
  expect(await state("3")).toBe("stale");
  await env.DB.prepare(`INSERT INTO native_paired_transport_apple_status
   (credential_id,operation_id,first_receipt_json,issuer_b64,signer_b64,apple_evidence_expires_at_ms)
   VALUES(?,?,?,?,?,?)`).bind(credential.id,operation,receipt,"AA==","AA==",hardExpiry).run();
  expect(await state("3")).toBe("stale");
  await env.DB.prepare("UPDATE native_paired_transport_apple_status SET apple_evidence_expires_at_ms=? WHERE operation_id=?")
   .bind(expired,operation).run();
  expect(await state("3")).toBe("expired_apple_evidence");
  expect(await state("2")).toBe("stale");
  expect(await state()).toBe("stale");
  expect(await state("3",{...select,pair_binding:"d".repeat(64)})).toBe("absent");
  const other = await issueInstallToken(env.DB,{ha_install_id:"different-installation"});
  expect(await state("3",select,other.token)).toBe("absent");
  await env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=1 WHERE run_id='101'").run();
  expect(await state("3")).toBe("stale");
  await env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=0 WHERE run_id='101'").run();
  expect((await post("retire",select)).status).toBe(200);
  expect(await state("3")).toBe("retired");
 });

 it("allows exactly one fresh challenge after hard expiry on the same pair", async () => {
  expect((await post("challenge", original)).status).toBe(200);
  const old = {version:1,operation_id:original.operation_id,pair_binding:original.pair_binding};
  const expired=Date.now()-1_000;
  const receipt=canonical({...old,state:"registered",evidence_expires_at_ms:expired});
  await env.DB.prepare(`UPDATE native_paired_transport_originals
   SET receipt_json=?,evidence_expires_at_ms=?,core_public_spki=?,
    distribution_receipt_sha256=(SELECT signed_receipt_sha256 FROM ordinary_host_wake_distributions WHERE run_id='101')
   WHERE operation_id=?`).bind(receipt,expired,base64Encode(await crypto.subtle.exportKey("spki",core.publicKey)),
    old.operation_id).run();
  const replacement=async (operation: string, predecessor=old.operation_id as string, privateKey=core.privateKey) => ({
   ...original,operation_id:operation,expired_predecessor_id:predecessor,
   expired_predecessor_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,privateKey,
    pairedTransportRecoveryBytes(operation,predecessor,old.pair_binding as string))),
  });
  const candidate=await replacement("replacement-a");
  expect((await post("challenge",candidate)).status).toBe(409);
  await env.DB.prepare(`INSERT INTO native_paired_transport_apple_status
   (credential_id,operation_id,first_receipt_json,issuer_b64,signer_b64,apple_evidence_expires_at_ms)
   VALUES(?,?,?,?,?,?)`).bind(credential.id,old.operation_id,receipt,"AA==","AA==",expired).run();
  expect((await post("challenge",{...candidate,owner_binding:"d".repeat(64)})).status).toBe(409);
  expect((await post("challenge",await replacement("replacement-a","unknown-predecessor"))).status).toBe(409);
  const unrelated=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
  expect((await post("challenge",await replacement("wrong-key",old.operation_id as string,unrelated.privateKey))).status).toBe(403);
  const legacy={...original,operation_id:"legacy-attempt"};
  expect((await post("challenge",legacy)).status).toBe(409);
  const concurrent=[candidate,await replacement("replacement-b")];
  const outcomes=await Promise.all(concurrent.map(value=>post("challenge",value)));
  expect(outcomes.map(outcome=>outcome.status).sort()).toEqual([200,409]);
  const index=outcomes.findIndex(outcome=>outcome.status===200);
  const accepted=concurrent[index];
  const challenge=await outcomes[index].json();
  expect(challenge).toMatchObject({operation_id:accepted.operation_id});
  expect(await (await post("challenge",accepted)).json()).toEqual(challenge);
  expect(await (await post("status",old,credential.token,"3")).json()).toMatchObject({state:"expired_apple_evidence"});
  expect(await (await post("status",old,credential.token,"2")).json()).toMatchObject({state:"expired"});
  await env.DB.prepare("UPDATE native_paired_transport_originals SET challenge_expires_at_ms=? WHERE operation_id=?")
   .bind(expired,accepted.operation_id).run();
  const afterExpiry=await replacement("replacement-after-expiry");
  expect((await post("challenge",afterExpiry)).status).toBe(200);
  expect((await post("retire",old)).status).toBe(200);
  expect((await post("challenge",afterExpiry)).status).toBe(409);
 });

 it("reports confirmed absence separately from credential failure without creating a row", async () => {
  const known = {version:1,operation_id:original.operation_id,pair_binding:original.pair_binding};
  const response = await post("status",known);
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual({version:1,state:"absent",expires_at_ms:null});
  expect(await env.DB.prepare("SELECT count(*) AS n FROM native_paired_transport_originals").first()).toEqual({n:0});
  await env.DB.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  expect((await post("status",known)).status).toBe(401);
 });

 it("can renew the same current pairing only after authoritative pending expiry, with one winner", async () => {
  const challenge = await (await post("challenge", original)).json();
  const previous = {version:1,operation_id:original.operation_id,pair_binding:original.pair_binding};
  const next = {...original,operation_id:"renewed-original"};
  const confirmedStatus = (value: unknown) => post("status", value, credential.token, "2");
  expect(await (await confirmedStatus(previous)).json()).toMatchObject({state:"pending"});
  expect((await post("challenge",next)).status).toBe(409);
  const expiry = Date.now()-1;
  await env.DB.prepare("UPDATE native_paired_transport_originals SET challenge_expires_at_ms=?").bind(expiry).run();
  expect(await (await post("status",previous)).json()).toMatchObject({state:"expired"});
  expect(await (await confirmedStatus(previous)).json()).toEqual({version:1,state:"expired_unregistered",expires_at_ms:expiry});
  expect(await (await confirmedStatus({...previous,pair_binding:"d".repeat(64)})).json()).toMatchObject({state:"absent"});
  const contenders = await Promise.all([post("challenge",next),post("challenge",{...next,operation_id:"another-original"})]);
  expect(contenders.map(item => item.status).sort()).toEqual([200,409]);
  const renewed = await contenders.find(item => item.status===200)!.json<{operation_id:string;challenge_nonce:string}>();
  expect(renewed.challenge_nonce).not.toBe(challenge.challenge_nonce);
  expect((await post("register",await signedRegister(challenge))).status).toBe(409);
  expect((await post("challenge",original)).status).toBe(409);
  expect((await post("retire",previous)).status).toBe(200);
  expect(await (await confirmedStatus(previous)).json()).toMatchObject({state:"retired"});
  expect(await (await confirmedStatus({...previous,operation_id:renewed.operation_id})).json()).toMatchObject({state:"retired"});
  expect((await post("challenge",{...original,operation_id:"after-withdrawal"})).status).toBe(409);
  expect((await post("challenge",{...original,operation_id:"new-pair",pairing_generation:"genuine-new-pair"})).status).toBe(200);
 });

 it("retains the established Apple key on status expiry without authorizing rotation",async () => {
  await post("challenge",original);
  const appleKey = "a".repeat(64);
  await env.DB.prepare("UPDATE native_paired_transport_originals SET receipt_json='{}',apple_key_sha256=?,evidence_expires_at_ms=?")
   .bind(appleKey,Date.now()+60_000).run();
  const next = {...original,operation_id:"renew-evidence"};
  expect((await post("challenge",next)).status).toBe(409);
  await env.DB.prepare("UPDATE native_paired_transport_originals SET evidence_expires_at_ms=?").bind(Date.now()-1).run();
  expect((await post("challenge",{...next,apns_environment:"production"})).status).toBe(409);
  expect((await post("challenge",{...next,owner_binding:"e".repeat(64)})).status).toBe(409);
  expect((await post("challenge",next)).status).toBe(409);
  const retired = await post("status", {version:1,operation_id:original.operation_id,pair_binding:original.pair_binding});
  expect(await retired.json()).toMatchObject({state:"stale"});
  expect(await env.DB.prepare("SELECT retired,retirement_reason,apple_key_sha256 FROM native_paired_transport_originals").first())
   .toEqual({retired:0,retirement_reason:null,apple_key_sha256:appleKey});
 });

 it("does not reach Apple proof verification after the original policy pin changes", async () => {
  const challenge = await (await post("challenge",original)).json();
  await env.DB.prepare("UPDATE native_paired_transport_originals SET apple_policy_sha256=?").bind("a".repeat(64)).run();
  const refused = await post("register",await signedRegister(challenge));
  expect(refused.status).toBe(503);
  expect(await refused.json()).toEqual({error:"native_transport_apple_policy_unavailable"});
 });

 it("cannot restart an expired original", async () => {
  const challenge = await (await post("challenge", original)).json();
  await env.DB.prepare("UPDATE native_paired_transport_originals SET challenge_expires_at_ms=?")
   .bind(Date.now()-1).run();
  expect((await post("register", await signedRegister(challenge))).status).toBe(409);
  expect((await post("challenge", original)).status).toBe(409);
 });
});

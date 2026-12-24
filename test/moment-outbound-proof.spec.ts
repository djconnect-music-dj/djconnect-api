import { createExecutionContext, env, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import registrationSchema from "../migrations/0001_initial.sql?raw";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import diagnosticsSchema from "../migrations/0006_privacy_safe_diagnostics.sql?raw";
import optInSchema from "../migrations/0019_app_moment_opt_in.sql?raw";
import operationSchema from "../migrations/0020_watch_moment_operations.sql?raw";
import ownerSchema from "../migrations/0021_app_moment_owner.sql?raw";
import revocationsSchema from "../migrations/0024_ordinary_push_revocations.sql?raw";
import receiptSchema from "../migrations/0025_ordinary_push_receipt_capability.sql?raw";
import distributionSchema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import pairedSchema from "../migrations/0027_native_paired_transport.sql?raw";
import projectReleaseSchema from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import {createProtectedProjectReleaseIntake,projectReleaseProvenanceBytes} from "../src/native-push/project-release-catalog";
import {projectMacAttestationProfile} from "../src/native-push/project-release-runtime";
import macDistributionSchema from "../migrations/0037_ordinary_macos_alert_distributions.sql?raw";
import {selectOrdinaryMacSignedDistribution} from "../src/native-push/ordinary-mac-distribution";
import applePushArtifactProfile from "../deployment/apple-push-production.json";
import renewalSchema from "../migrations/0036_paired_transport_apple_status.sql?raw";
import challengeSchema from "../migrations/0030_portable_moment_outbound_challenges.sql?raw";
import alertConsentSchema from "../migrations/0031_ordinary_alert_consent.sql?raw";
import alertProfileSchema from "../migrations/0032_ordinary_alert_profile_bindings.sql?raw";
import alertRotationSchema from "../migrations/0033_ordinary_alert_recipient_rotations.sql?raw";
import askDJDeliverySchema from "../migrations/0035_ordinary_ask_dj_deliveries.sql?raw";
import askDJRetrySchema from "../migrations/0048_ordinary_ask_dj_transient_retries.sql?raw";
import { base64Encode, base64Url, sha256Hex } from "../src/crypto";
import worker from "../src/index";
import { pairedTransportSigningBytes } from "../src/native-push/paired-transport";
import { createOrdinaryAlertConsentRegistry, ordinaryAlertConsentSigningBytes } from "../src/ordinary-alerts/consent";
import { admitOrdinaryAlertDelivery, hasOrdinaryAskDJDecision } from "../src/ordinary-alerts/delivery";
import { ordinaryAskDJSigningBytes, type AskDJChallenge, type AskDJNotification, type AskDJOriginal } from "../src/ordinary-alerts/ask-dj-wire";
import { issueInstallToken } from "../src/repositories/installTokens";
import type { ApnsEnvironment, Registration } from "../src/types";
import { momentProducerTranscript } from "../src/watch-moment/producer-proof";
import { canonical, CATEGORY, VERSION, type MomentEvent } from "../src/watch-moment/wire";

const installation = "fixture-ha";
const op = "paired-transport-operation";
const generation = "fixture-pair-generation";
const owner = "a".repeat(64);
const device = "djconnect-ios-ABCDEFGHIJKL";
const appTopic = "dev.djconnect.ios";
const encryption = btoa("0123456789abcdef0123456789abcdef");
const keys = {name: "ECDSA", namedCurve: "P-256"};
const signatureAlgorithm = {name: "ECDSA", hash: "SHA-256"};
const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response("{}", {status: 200}));
let core: CryptoKeyPair;
let credential: Awaited<ReturnType<typeof issueInstallToken>>;
let event: MomentEvent;
let apnsEnvironment: ApnsEnvironment;
let providerKey: string;

const signed = vi.hoisted(() => ({build: "", category: "", measurement: ""}));
vi.mock("../coordinator/host-app-wake-receiving/native-apple-evidence.mjs", async original => {
 const actual = await original<typeof import("../coordinator/host-app-wake-receiving/native-apple-evidence.mjs")>();
 return {...actual, async verifyAppleAttestationEvidence(...args: Parameters<typeof actual.verifyAppleAttestationEvidence>) {
  // Only Apple's external verification is modeled. Both API routes, the Core signature, the
  // protected build join, ordinary registration, and the final D1 provider fence are real.
  const resolve = args[7];
  if (signed.measurement && !resolve) return null;
  const build = signed.measurement && resolve ? await resolve(signed.measurement,args[4].signal) : signed.build;
  return {bundle_version: build, ...(signed.measurement ? {mac_cdhash_sha256:signed.measurement} : {}),
   public_key_spki_b64: "fixture-modeled-apple-key",
   launch_validation_category_b64: signed.category, expires: Date.now()+60_000, statusExpiresAt: Date.now()+60_000,
   receiptCertificates:{issuer_b64:"AA==",signer_b64:"AA=="}};
 }};
});

async function post(path: string, value: unknown, token = credential.token, db = env.DB,
 flags: Record<string,string> = {NATIVE_PAIRED_TRANSPORT_ENABLED: "1", ORDINARY_MOMENTS_ENABLED: "1"},
 extraHeaders: Record<string,string> = {}) {
 const ctx = createExecutionContext();
 const response = await worker.fetch(new Request("https://api.djconnect.dev/v1/push/"+path, {method: "POST",
  headers: {authorization: "Bearer " + token, "content-type": "application/json", ...extraHeaders}, body: canonical(value)}),
  {...env, DB: db, APNS_TEAM_ID: "TEAM123456", APNS_KEY_ID: "fixture", APNS_TOKEN_ENCRYPTION_KEY: encryption,
   APNS_PRIVATE_KEY: providerKey, APNS_PRODUCTION_KEY_ID: "PROD123456",
   APNS_PRODUCTION_PRIVATE_KEY: providerKey, ORDINARY_ALERT_CONSENT_ENABLED:"0", ORDINARY_ASK_DJ_ENABLED:"0",
   ORDINARY_ASK_DJ_LEGACY_FENCE_ENABLED:"0", ORDINARY_MOMENTS_ENABLED:"0", ...flags}, ctx);
 await waitOnExecutionContext(ctx);
 return response;
}

async function registerConsent(withConsent: boolean, token="e".repeat(64)) {
 const response = await post("register", {ha_install_id: installation, ha_user_hash: owner, device_id: device,
  client_type: "ios", apns_environment: apnsEnvironment, app_bundle_id: appTopic, apns_token: token,
  categories: withConsent ? ["ask_dj", CATEGORY] : ["ask_dj"], ...(withConsent ? {moment_owner_hash: owner} : {})});
 expect(response.status).toBe(200);
}

async function pair(realm: ApnsEnvironment = "sandbox", withConsent = true,
 binding = {operation:op,generation,profile:owner,pair:"b".repeat(64)}) {
 apnsEnvironment = realm;
 const spki = await crypto.subtle.exportKey("spki", core.publicKey);
 const original = {version: 1, operation_id: binding.operation, pairing_generation: binding.generation, pair_binding: binding.pair,
  owner_binding: await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-OWNER-V1",installation,binding.profile])),
  device_binding: await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-DEVICE-V1",installation,"ios",device])),
  core_key_thumbprint: new Uint8Array(await crypto.subtle.digest("SHA-256", spki)).toHex(),
  client_type: "ios", apns_environment: realm};
 const distribution = realm === "sandbox" ? "development" : "testflight";
 const entitlement = realm === "sandbox" ? "development" : "production";
 signed.build = "90112";
 signed.category = realm === "sandbox" ? "AwAAAA==" : "AgAAAA==";
 const receipt = canonical({schema_version: 1, kind: "ordinary_host_wake_signed_distribution_v1", signed_bundle_id: appTopic,
  signed_team_id: "ZEML4LPXH4", signed_bundle_build: signed.build, candidate_sha: "c".repeat(40),
  signed_artifact_sha256: "d".repeat(64), distribution, aps_environment_entitlement: entitlement,
  app_attest_environment_entitlement: entitlement, device_families: [1, 2]});
 await env.DB.prepare("INSERT OR IGNORE INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
  .bind("201", "1", "c".repeat(40), appTopic, signed.build, "ZEML4LPXH4", distribution, realm, "d".repeat(64),
   await sha256Hex(receipt), receipt, 1, 1).run();
 const issued = await post("native/installation/transport/challenge", original);
 expect(issued.status).toBe(200);
 const challengeBody = await issued.json();
 await registerConsent(withConsent);
 const now = Date.now();
 event = {version: VERSION, event_type: "dj_moment_published", event_id: "moment-event", ha_install_id: installation,
  ha_user_hash: owner, device_id: device, session_id: "active-session", moment_id: "proactive-moment", created_at_ms: now,
  expires_at_ms: now+60_000, locale: "nl"};
 return async () => {
  const signature = await crypto.subtle.sign(signatureAlgorithm, core.privateKey, pairedTransportSigningBytes(challengeBody, original));
  const response = await post("native/installation/transport/register", {version: 1, operation_id: binding.operation,
   core_public_key_spki_b64: base64Encode(spki), core_signature_b64url: base64Url(signature),
   apple_proof: {key_id_b64: base64Encode(new Uint8Array(32).fill(binding.operation===op ? 3 : 4)), proof_b64: "AA=="}});
  expect(response.status).toBe(200);
 };
}

const portableFlags = {NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_MOMENTS_ENABLED:"1",ORDINARY_ALERT_CONSENT_ENABLED:"1"};
const postPortable = (path:string,value:unknown,bearer=credential.token,db=env.DB) => post(path,value,bearer,db,portableFlags);
const challenge = (clientType = "ios", original = event, bearer = credential.token) => postPortable(
 `moments/outbound/${clientType}/challenge`, {version: 1, event: original, transport_operation_id: op}, bearer);
async function consume(clientType = "ios") {
 const issued = await challenge(clientType);
 expect(issued.status).toBe(200);
 const proof = await issued.json<{event_sha256:string; challenge:string; deadline_ms:number; audience:string; pairing_generation:string}>();
 const raw = await crypto.subtle.sign(signatureAlgorithm, core.privateKey, momentProducerTranscript(proof.audience,
  proof.event_sha256, proof.challenge, "send", proof.deadline_ms));
 return {version: 1, event, transport_operation_id: op, challenge: proof.challenge, deadline_ms: proof.deadline_ms,
  pairing_generation: proof.pairing_generation, signature: base64Url(raw)};
}

function beforeFinalRead(effect: () => Promise<unknown>) {
 return new Proxy(env.DB, { get(target, key) {
  if (key === "prepare") return (sql: string) => {
   const statement = target.prepare(sql);
   if (!sql.includes("r.apns_token_key_version IS ?") || !sql.includes("native_paired_transport_originals")) return statement;
   return {bind(...values: unknown[]) {
    const bound = statement.bind(...values);
    return { async first() { await effect(); return bound.first(); } };
   }};
  };
  const value = Reflect.get(target, key, target);
  return typeof value === "function" ? value.bind(target) : value;
 } });
}

type SignedAlertOriginal = Parameters<typeof ordinaryAlertConsentSigningBytes>[1];
type RotationOriginal = Extract<SignedAlertOriginal,{action:"rotate"}>;
type AlertOriginal = Exclude<SignedAlertOriginal,RotationOriginal>;
type AlertChallenge = Parameters<typeof ordinaryAlertConsentSigningBytes>[0];
type AlertReceipt = Awaited<ReturnType<ReturnType<typeof createOrdinaryAlertConsentRegistry>["apply"]>>;
const alertToken = "e".repeat(64);
const alertPath = "native/installation/alerts/consent";
const alertRuntime = {NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_ALERT_CONSENT_ENABLED:"1"};
const postAlert = (suffix:string,value:unknown,bearer=credential.token,db=env.DB) =>
 post(alertPath+suffix,value,bearer,db,alertRuntime);
const signal = () => new AbortController().signal;
const receiptRef = ({registration_id,consent_generation}:AlertReceipt) => ({registration_id,consent_generation});
async function alertOriginal(channel:AlertOriginal["channel"], action:AlertOriginal["action"]="register",
 previous:AlertOriginal["previous"]=null):Promise<AlertOriginal> {
 return {version:1,action,operation_id:crypto.randomUUID(),channel,transport_operation_id:op,apns_environment:apnsEnvironment,
  previous,apns_token_sha256:action==="register" ? await sha256Hex(alertToken) : null,
  private_reply_readback:action==="register" && channel==="ask_dj",ha_install_id:installation,
  install_credential_id:credential.id,pairing_generation:generation,device_id:device,client_type:"ios",profile_binding:owner};
}

async function alertProof(registry:ReturnType<typeof createOrdinaryAlertConsentRegistry>, original:AlertOriginal) {
 return signAlert(original,await registry.issue(credential.token,original,signal()));
}

async function signAlert(original:SignedAlertOriginal,challenge:AlertChallenge) {
 const coreWire=Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-ORDINARY-ALERT-CONSENT-V1","POST","/v1/push/native/installation/alerts/consent",challenge,original,
 ])));
 expect(ordinaryAlertConsentSigningBytes(challenge,original)).toEqual(coreWire);
 const raw=await crypto.subtle.sign(signatureAlgorithm,core.privateKey,coreWire);
 return {version:1,original,challenge,core_signature_b64url:base64Url(raw)};
}

async function issueAlertHttp(original:SignedAlertOriginal) {
 const response=await postAlert("/challenge",original);
 expect(response.status).toBe(200);
 return signAlert(original,await response.json<AlertChallenge>());
}

async function rotationOriginal(previous_registration_id:string,token:string):Promise<RotationOriginal> {
 return {version:1,action:"rotate",operation_id:crypto.randomUUID(),transport_operation_id:op,apns_environment:apnsEnvironment,
  previous_registration_id,apns_token_sha256:await sha256Hex(token),ha_install_id:installation,install_credential_id:credential.id,
  pairing_generation:generation,device_id:device,client_type:"ios",profile_binding:owner};
}

async function commitAlertChoice(channel:AlertOriginal["channel"],action:AlertOriginal["action"]="register",
 previous:AlertOriginal["previous"]=null) {
 const proof=await issueAlertHttp(await alertOriginal(channel,action,previous));
 const response=await postAlert("",action==="register" ? {proof,apns_token:alertToken} : {proof});
 expect(response.status).toBe(200);
 return response.json<AlertReceipt>();
}

async function preparePortable(realm:ApnsEnvironment="sandbox") {
 await (await pair(realm))();
 const optedIn=await commitAlertChoice(CATEGORY);
 const published=Date.now();
 event={...event,created_at_ms:published,expires_at_ms:published+60_000};
 return optedIn;
}

const askDJOutboundPath="ask-dj/outbound/ios";
const askDJFlags={...alertRuntime,ORDINARY_ASK_DJ_ENABLED:"1"};
const postAskDJ=(suffix:string,body:unknown,token=credential.token,db=env.DB) =>
 post(askDJOutboundPath+suffix,body,token,db,askDJFlags);
const retryAskDJ=(suffix:string,body:unknown,db=env.DB) =>
 post(askDJOutboundPath+suffix,body,credential.token,db,askDJFlags,{"X-DJConnect-Push-Retry":"1"});
const askDJMessageID="efc42bae-f518-4fd2-a98c-b35483a64139";

function askDJOriginal(notification:AskDJNotification):AskDJOriginal {
 const at=Date.now();
 return {version:1,ha_install_id:installation,install_credential_id:credential.id,transport_operation_id:op,
  pairing_generation:generation,profile_binding:owner,device_id:device,client_type:"ios",apns_environment:apnsEnvironment,
  created_at_ms:at,expires_at_ms:Math.floor(at/1000+60)*1000,notification};
}

async function signAskDJ(original:AskDJOriginal, challenge:AskDJChallenge) {
 const coreWire=Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-ORDINARY-ASK-DJ-OUTBOUND-V1","POST","/v1/push/ask-dj/outbound/ios/dispatch",challenge,original,
 ])));
 expect(ordinaryAskDJSigningBytes(challenge,original)).toEqual(coreWire);
 const signature=await crypto.subtle.sign(signatureAlgorithm,core.privateKey,coreWire);
 return {version:1,original,challenge,core_signature_b64url:base64Url(signature)};
}

async function issueAskDJ(original:AskDJOriginal) {
 const response=await postAskDJ("/challenge",original);
 expect(response.status).toBe(200);
 return signAskDJ(original,await response.json<AskDJChallenge>());
}

describe("Portable Moments — same attested pair, exact recipient opt-in and one provider effect", () => {
 beforeAll(async () => {
  for (const sql of [registrationSchema, installSchema, diagnosticsSchema, optInSchema, ownerSchema, operationSchema,
   revocationsSchema, receiptSchema, distributionSchema, pairedSchema, renewalSchema, challengeSchema, alertConsentSchema, alertProfileSchema,
   alertRotationSchema, askDJDeliverySchema, macDistributionSchema, projectReleaseSchema]) {
   for (const statement of sql.replace(/^--.*$/gm, "").split(/;(?=\s*\n\s*\n|\s*$)/).map(part => part.trim()).filter(Boolean))
    await env.DB.prepare(statement).run();
  }
  // Upgrade a populated old journal as well as running the migrated schema
  // through the standard registration, dispatch and status fixtures below.
  await env.DB.prepare("INSERT INTO ordinary_ask_dj_deliveries VALUES(?,?,?,?,?,?,?,?,?,?,?)")
   .bind("old-row","fixture-install","credential","transport","generation","digest","nonce",10,20,"provider_rejected",503).run();
  for (const statement of askDJRetrySchema.replace(/^--.*$/gm,"").split(";").map(part=>part.trim()).filter(Boolean))
   await env.DB.prepare(statement).run();
  expect(await env.DB.prepare("SELECT state,provider_status,provider_attempts,retry_at_ms,retry_recipient_sha256 FROM ordinary_ask_dj_deliveries").first())
   .toEqual({state:"provider_rejected",provider_status:503,provider_attempts:0,retry_at_ms:null,retry_recipient_sha256:null});
  await env.DB.prepare("DELETE FROM ordinary_ask_dj_deliveries WHERE publication_key='old-row'").run();
  const provider = await crypto.subtle.generateKey(keys, true, ["sign", "verify"]);
  const key = base64Encode(await crypto.subtle.exportKey("pkcs8", provider.privateKey));
  providerKey = `-----BEGIN PRIVATE KEY-----\n${key}\n-----END PRIVATE KEY-----`;
 });
 beforeEach(async () => {
  signed.measurement = "";
  await env.DB.batch(["app_moment_outbound_challenges", "native_paired_transport_originals", "ordinary_host_wake_distributions", "ordinary_macos_alert_distributions",
   "watch_moment_operations", "registrations", "ordinary_push_revocations", "install_tokens",
   "ordinary_alert_consent_challenges","ordinary_alert_consent_receipts","ordinary_alert_profile_bindings","ordinary_alert_recipient_rotations",
   "ordinary_ask_dj_deliveries","apple_project_push_releases","apple_project_push_release_revoked_authorities"]
   .map(table => env.DB.prepare(`DELETE FROM ${table}`)));
  fetcher.mockClear();
  vi.spyOn(globalThis, "fetch").mockImplementation(fetcher);
  credential = await issueInstallToken(env.DB, {ha_install_id: installation});
  core = await crypto.subtle.generateKey(keys, true, ["sign", "verify"]);
 });
 afterEach(() => vi.restoreAllMocks());

 it.each(["legacy","retired-v2","project-build-a","project-build-b","project-measured"])
 ("qualifies separate Mac pairing, signed consent and exact ordinary alerts (%s)",async(mode)=>{
  const profiled=mode==="retired-v2";
  const project=mode.startsWith("project");
  const authority="c".repeat(64);
  const attestationProfile="macos_sandbox_apns_production_app_attest_v1";
  const profileFields=profiled?{attestation_profile:attestationProfile}:project?{attestation_profile:projectMacAttestationProfile}:{};
  const source="545deabe87b5f4714ac77fa3209c4d38ef6c0957";
  const flags={...portableFlags,...applePushArtifactProfile.vars,APNS_SANDBOX_KEY_ID:"SBOX123456",APNS_SANDBOX_PRIVATE_KEY:providerKey,...(project?{PROJECT_RELEASE_CATALOG_AUTHORITY:authority}:{})};
  expect(flags.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED).toBe("1");
  const mac=(path:string,body:unknown)=>post(path,body,credential.token,env.DB,flags);
  const ownDevice="djconnect-macos-ABCDEFGHIJKL", bundle="dev.djconnect.mac";
  const spki=await crypto.subtle.exportKey("spki",core.publicKey);
  const pairOriginal={version:1,operation_id:op,pairing_generation:generation,pair_binding:"b".repeat(64),
   owner_binding:await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-OWNER-V1",installation,owner])),
   device_binding:await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-DEVICE-V1",installation,"macos",ownDevice])),
   core_key_thumbprint:new Uint8Array(await crypto.subtle.digest("SHA-256",spki)).toHex(),client_type:"macos",apns_environment:"sandbox",...profileFields};
  const pairRoute="native/installation/transport/";
  signed.build=profiled?"40589":mode==="project-build-a"?"9041337":mode==="project-build-b"?"9716221":"90112"; signed.category="AwAAAA==";
  const catalogOriginal={schema_version:profiled?2:1,kind:profiled?"ordinary_mac_alert_signed_distribution_v2":"ordinary_mac_alert_signed_distribution_v1",candidate_sha:profiled?source:"c".repeat(40),
   signed_artifact_sha256:"d".repeat(64),signed_executable_sha256:"e".repeat(64),signed_bundle_id:bundle,
   signed_team_id:"ZEML4LPXH4",signed_bundle_build:signed.build,distribution:"development",apns_environment:"sandbox",
   aps_environment_entitlement:"development",app_attest_environment_entitlement:profiled?null:"development",mac_app_attest_opt_in:"CDhash",...profileFields};
  let catalogRun=30;
  const intake=async (receipt:object)=>{
   const bytes=canonical(receipt),digest=await sha256Hex(bytes);
   await env.DB.prepare("INSERT INTO ordinary_macos_alert_distributions(signed_receipt_sha256,run_id,run_attempt,build,receipt_json,intake_provenance_json) VALUES(?,?,?,?,?,?)")
    .bind(digest,String(catalogRun++),"1",signed.build,bytes,canonical({unsigned_artifact_sha256:"f".repeat(64),...(profiled?{target_device:"macmini",
      manifest_id:"release-apple-internal-4.1.21-40589-mac-mini"}:{})})).run();
   return digest;
  };
  if(profiled){
   await intake(catalogOriginal);
   expect((await mac(pairRoute+"challenge",pairOriginal)).status).toBe(403);
   await expect(selectOrdinaryMacSignedDistribution(env.DB,"sandbox",signed.build,Date.now()+5000,Date.now,
    attestationProfile)).rejects.toThrow();
   expect(fetcher).not.toHaveBeenCalled();
   return;
  }
  expect((await mac(pairRoute+"challenge",pairOriginal)).status).toBe(503);
  let catalog:string|undefined;
  if(project){
   const d={schema_version:1,kind:"apple_project_push_release_v1",profile:"macos_internal",platform:"macos",
    bundle_id:bundle,team_id:"ZEML4LPXH4",build:signed.build,source_sha:"b".repeat(40),signed_artifact_sha256:"d".repeat(64),
    signed_executable_sha256:"e".repeat(64),artifact_format:"djconnect-signed-app-tree-v1",distribution:"development",
    apns_environment:"sandbox",app_attest_environment:"production",app_attest_signing_shape:"mac_cdhash_no_environment",
    roles:["ask_dj","moments"],expires_at_ms:Date.now()+30_000};
   const raw=canonical(d), digest=await sha256Hex(raw);
   const pin={repositoryId:1264041589,workflowPath:".github/workflows/synthetic-private-sign.yml",
    environment:"fixture-exclusive",profile:"macos_internal"} as const;
   const opaque=Uint8Array.of(10,20,30);
   // Real closed catalog writer; only its protected release proof port is fixture.
   const write=createProtectedProjectReleaseIntake(env.DB,pin,async (input,proof)=>{
    if(input.toHex()!==projectReleaseProvenanceBytes(raw).toHex()||proof.toHex()!==opaque.toHex())return null;
    return {...pin,kind:"verified_apple_project_release_provenance_v1",descriptorDigest:digest,sourceSha:d.source_sha,
     signedArtifactSha256:d.signed_artifact_sha256,signedExecutableSha256:d.signed_executable_sha256,
     extensionExecutableSha256:null,workflowArtifactDigest:"f".repeat(64),runId:"22",runAttempt:"1",artifactId:"77"};
   },authority);
   await expect(write(raw,Uint8Array.of(0),new AbortController().signal)).rejects.toThrow();
   expect((await mac(pairRoute+"challenge",pairOriginal)).status).toBe(503);
   await expect(write(raw,opaque,new AbortController().signal)).resolves.toMatchObject({descriptorDigest:digest});
   if(mode==="project-measured") {
    const extension={...d,profile:"macos_widget_internal",roles:["widgetkit"],
     extension_bundle_id:"dev.djconnect.mac.track-insight-widget",extension_executable_sha256:"6".repeat(64),
     mac_cdhash_sha256:"82".repeat(32)};
    const measurement=canonical(extension), measurementDigest=await sha256Hex(measurement);
    const macPin={...pin,profile:"macos_widget_internal"} as const;
    const writeMeasurement=createProtectedProjectReleaseIntake(env.DB,macPin,async(input,proof)=>{
     if(input.toHex()!==projectReleaseProvenanceBytes(measurement).toHex()||proof.toHex()!==opaque.toHex())return null;
     return {...macPin,kind:"verified_apple_project_release_provenance_v1",descriptorDigest:measurementDigest,
      sourceSha:extension.source_sha,signedArtifactSha256:extension.signed_artifact_sha256,
      signedExecutableSha256:extension.signed_executable_sha256,extensionExecutableSha256:extension.extension_executable_sha256,
      workflowArtifactDigest:"f".repeat(64),runId:"22",runAttempt:"1",artifactId:"77"};
    },authority);
    await writeMeasurement(measurement,opaque,new AbortController().signal);
   }
   expect((await post(pairRoute+"challenge",pairOriginal,credential.token,env.DB,
    {...flags,PROJECT_RELEASE_CATALOG_AUTHORITY:"0".repeat(64)})).status).toBe(503);
   expect((await post(pairRoute+"challenge",pairOriginal,credential.token,env.DB,
    {...flags,PROJECT_RELEASE_CATALOG_AUTHORITY:""})).status).toBe(403);
   expect((await mac(pairRoute+"challenge",{...pairOriginal,attestation_profile:attestationProfile})).status).toBe(403);
  }else{
   const wrongDigest=await intake({...catalogOriginal,candidate_sha:"a".repeat(40),mac_app_attest_opt_in:"anything"});
   await expect(selectOrdinaryMacSignedDistribution(env.DB,"sandbox",signed.build,Date.now()+5000)).rejects.toThrow();
   catalog=await intake(catalogOriginal);
   expect((await mac(pairRoute+"challenge",pairOriginal)).status).toBe(503);
   await env.DB.prepare("DELETE FROM ordinary_macos_alert_distributions WHERE signed_receipt_sha256=?").bind(wrongDigest).run();
  }
  expect((await post(pairRoute+"challenge",pairOriginal)).status).toBe(project?403:503);
  expect((await mac(pairRoute+"challenge",{...pairOriginal,apns_environment:"production"})).status).toBe(503);
  await expect(selectOrdinaryMacSignedDistribution(env.DB,"production",signed.build,Date.now()+5000)).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
  const pairing=await mac(pairRoute+"challenge",pairOriginal);
  expect(pairing.status).toBe(200);
  const coreProof=await crypto.subtle.sign(signatureAlgorithm,core.privateKey,pairedTransportSigningBytes(await pairing.json(),pairOriginal));
  const registrationProof={version:1,operation_id:op,core_public_key_spki_b64:base64Encode(spki),
   core_signature_b64url:base64Url(coreProof),apple_proof:{key_id_b64:base64Encode(new Uint8Array(32).fill(3)),proof_b64:"AA=="}};
  if(project){
   const exactBuild=signed.build;
   signed.build="99155801";
   expect((await mac(pairRoute+"register",registrationProof)).status).toBe(403);
   signed.build=exactBuild;
  }
  if(mode==="project-measured") {
   signed.build="";
   signed.measurement="23".repeat(32);
   expect((await mac(pairRoute+"register",registrationProof)).status).toBe(403);
   signed.measurement="82".repeat(32);
  }
  const neutral=await mac(pairRoute+"register",registrationProof);
  expect(neutral.status).toBe(200);
  expect(await neutral.json()).toMatchObject({client_type:"macos",apns_environment:"sandbox",state:"registered",...profileFields});
  const reg=await mac("register",{ha_install_id:installation,ha_user_hash:owner,device_id:ownDevice,client_type:"macos",
   app_bundle_id:bundle,apns_environment:"sandbox",apns_token:alertToken,categories:["ask_dj",CATEGORY],moment_owner_hash:owner});
  expect(reg.status).toBe(200);
  for(const channel of ["ask_dj",CATEGORY] as const){
   const original={...await alertOriginal(channel),client_type:"macos",apns_environment:"sandbox",device_id:ownDevice} as AlertOriginal;
   const challenge=await mac(alertPath+"/challenge",original);
   expect(challenge.status).toBe(200);
   const proof=await signAlert(original,await challenge.json<AlertChallenge>());
   expect((await mac(alertPath,{proof,apns_token:alertToken})).status).toBe(200);
  }
  const time=Date.now();
  const ask={...askDJOriginal({kind:"history",history_revision:913,needs_confirmation:false,client_message_id:null}),
   apns_environment:"sandbox",client_type:"macos",device_id:ownDevice,created_at_ms:time,expires_at_ms:time+45_000} as AskDJOriginal;
  const askPath="ask-dj/outbound/macos";
  expect((await post("ask-dj/outbound/ios/challenge",ask,credential.token,env.DB,flags)).status).toBe(400);
  const askChallenge=await mac(askPath+"/challenge",ask);
  expect(askChallenge.status).toBe(200);
  const challengeData=await askChallenge.json<AskDJChallenge>();
  const askProof={version:1,original:ask,challenge:challengeData,core_signature_b64url:base64Url(
   await crypto.subtle.sign(signatureAlgorithm,core.privateKey,ordinaryAskDJSigningBytes(challengeData,ask)))};
  expect((await mac(askPath+"/dispatch",askProof)).status).toBe(200);
  const moment:MomentEvent={version:VERSION,event_type:"dj_moment_published",event_id:"mac-moment",ha_install_id:installation,
   ha_user_hash:owner,device_id:ownDevice,session_id:"active-session",moment_id:"mac-publication",created_at_ms:time,
   expires_at_ms:time+45_000,locale:"nl"};
  const momentPath="moments/outbound/macos";
  const momentOriginal={version:1,event:moment,transport_operation_id:op};
  const momentChallenge=await mac(momentPath+"/challenge",momentOriginal);
  expect(momentChallenge.status).toBe(200);
  const witness=await momentChallenge.json<{audience:string;event_sha256:string;challenge:string;deadline_ms:number;pairing_generation:string}>();
  expect(witness.audience).toBe("djconnect-moment-outbound-paired-transport-macos");
  const proofFor=async(audience:string)=>({...momentOriginal,challenge:witness.challenge,deadline_ms:witness.deadline_ms,
   pairing_generation:witness.pairing_generation,signature:base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,
    momentProducerTranscript(audience,witness.event_sha256,witness.challenge,"send",witness.deadline_ms)))});
  expect((await mac(momentPath+"/dispatch",await proofFor("djconnect-moment-outbound-paired-transport"))).status).toBe(403);
  expect((await mac(momentPath+"/dispatch",await proofFor(witness.audience))).status).toBe(200);
  expect(fetcher).toHaveBeenCalledTimes(2);
  // A distinct protected signing run of exactly the same unsigned source is
  // expected when installing one build on different Mac targets.
  if(!project) await intake({...catalogOriginal,signed_artifact_sha256:"1".repeat(64)});
  const stillCurrent=await mac(pairRoute+"status",{version:1,operation_id:op,pair_binding:pairOriginal.pair_binding,...profileFields});
  expect(await stillCurrent.json()).toMatchObject({state:"registered"});
  for(const [url,init] of fetcher.mock.calls){
   expect(String(url)).toBe("https://api.sandbox.push.apple.com/3/device/"+alertToken);
   const headers=new Headers(init?.headers);
   expect(headers.get("apns-topic")).toBe(bundle);
   expect(JSON.parse(atob(headers.get("authorization")!.slice("bearer ".length).split(".")[0]!)).kid).toBe("SBOX123456");
  }
  if(project) {
   // A proof issued while the release existed is not sufficient to send
   // when authority is revoked before the producer submits its proof.
   const laterMoment={...moment,event_id:"second-mac-moment",moment_id:"second-mac-publication"};
   const laterOriginal={...momentOriginal,event:laterMoment};
   const later=await mac(momentPath+"/challenge",laterOriginal);
   expect(later.status).toBe(200);
   const signedLater=await later.json<typeof witness>();
   const laterProof={...laterOriginal,challenge:signedLater.challenge,deadline_ms:signedLater.deadline_ms,
    pairing_generation:signedLater.pairing_generation,signature:base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,
     momentProducerTranscript(signedLater.audience,signedLater.event_sha256,signedLater.challenge,"send",signedLater.deadline_ms)))};
   await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities(authority) VALUES(?)").bind(authority).run();
   expect((await mac(momentPath+"/dispatch",laterProof)).status).toBe(403);
  } else await env.DB.prepare("UPDATE ordinary_macos_alert_distributions SET retired=1 WHERE signed_receipt_sha256=?").bind(catalog).run();
  const status=await mac(pairRoute+"status",{version:1,operation_id:op,pair_binding:pairOriginal.pair_binding,...profileFields});
  expect(await status.json()).toMatchObject({state:"stale"});
  expect((await mac(askPath+"/challenge",{...ask,notification:{...ask.notification,history_revision:914}})).status).toBe(403);
  expect((await mac(momentPath+"/challenge",momentOriginal)).status).toBe(403);
  expect(fetcher).toHaveBeenCalledTimes(2);
 });

 it.each(["sandbox", "production"] as const)("accepts one exact mobile alert in %s and denies exact replay", async realm => {
  await preparePortable(realm);
  const proof = await consume();
  const path = "moments/outbound/ios/dispatch";
  const send = () => post(path, proof, credential.token, env.DB, {...portableFlags,
   APNS_SANDBOX_KEY_ID:"SBOX123456", APNS_SANDBOX_PRIVATE_KEY:providerKey});
  const responses = await Promise.all([send(), send()]);
  expect(responses.map(response => response.status).sort()).toEqual([200,403]);
  const accepted = responses.find(response => response.status === 200)!;
  expect(await accepted.json()).toMatchObject({state: "provider_accepted", provider_status: 200});
  expect(fetcher).toHaveBeenCalledOnce();
  const [url, init] = fetcher.mock.calls[0]!;
  expect(String(url)).toBe(`https://${realm === "sandbox" ? "api.sandbox" : "api"}.push.apple.com/3/device/`+"e".repeat(64));
  expect(new Headers(init!.headers).get("apns-topic")).toBe(appTopic);
  const authorization = new Headers(init!.headers).get("authorization")!;
  const header = JSON.parse(atob(authorization.slice("bearer ".length).split(".")[0]!));
  expect(header.kid).toBe(realm === "sandbox" ? "SBOX123456" : "PROD123456");
  expect(JSON.parse(String(init!.body))).toMatchObject({aps:{category:"DJCONNECT_MOMENT_V1",alert:{title:"DJConnect · Nieuw DJ Moment"}}});
  expect((await challenge()).status).toBe(409);
 });

 it("reissues one exact portable challenge after a definitive transient provider rejection", async () => {
  await preparePortable("production");
  const path = "moments/outbound/ios/dispatch";
  const first = await consume();
  fetcher.mockResolvedValueOnce(Response.json({reason:"ServiceUnavailable"},{status:503}));
  const failed = await postPortable(path, first);
  expect(failed.status).toBe(200);
  const retry = await failed.json<{state:string;provider_status:number;retry_at_ms:number;expires_at_ms:number}>();
  expect(retry).toMatchObject({state:"retryable",provider_status:503,expires_at_ms:event.expires_at_ms});
  expect((await challenge()).status).toBe(409);
  expect((await postPortable(path,first)).status).toBe(403);
  expect(fetcher).toHaveBeenCalledOnce();

  await vi.waitFor(()=>expect(Date.now()).toBeGreaterThanOrEqual(retry.retry_at_ms),{timeout:3000});
  const replacement=await consume();
  expect(replacement.challenge).not.toBe(first.challenge);
  expect(replacement.event).toEqual(first.event);
  expect(replacement.deadline_ms).toBeLessThanOrEqual(event.expires_at_ms);
  expect((await challenge()).status).toBe(409);
  expect((await postPortable(path,first)).status).toBe(403);
  // An unused replacement challenge can itself be lost. Once expired it may
  // be reissued while the same provider retry is still due.
  await env.DB.prepare("UPDATE app_moment_outbound_challenges SET deadline_ms=? WHERE consumed_at_ms IS NULL")
   .bind(Date.now()-1).run();
  const renewed=await consume();
  expect((await postPortable(path,replacement)).status).toBe(403);
  const accepted=await postPortable(path,renewed);
  expect(await accepted.json()).toMatchObject({state:"provider_accepted",provider_status:200});
  expect((await challenge()).status).toBe(409);
  expect(fetcher).toHaveBeenCalledTimes(2);
 });

 it("keeps an ambiguous portable provider outcome terminal for challenge reissue", async () => {
  await preparePortable("production");
  const path = "moments/outbound/ios/dispatch";
  const proof=await consume();
  fetcher.mockRejectedValueOnce(new Error("synthetic transport ambiguity"));
  const uncertain=await postPortable(path,proof);
  expect(uncertain.status).toBe(200);
  expect(await uncertain.json()).toMatchObject({state:"unknown",provider_status:null,retry_at_ms:null});
  expect((await challenge()).status).toBe(409);
  expect((await postPortable(path,proof)).status).toBe(403);
  expect(fetcher).toHaveBeenCalledOnce();
 });

 it("fails closed on a partial sandbox override and preserves the replay fence", async () => {
  await preparePortable("sandbox");
  const proof = await consume();
  const path = "moments/outbound/ios/dispatch";
  const override = {APNS_SANDBOX_KEY_ID:"SBOX123456"};
  const partial = await post(path, proof, credential.token, env.DB, {...portableFlags,...override});
  expect(partial.status).toBe(503);
  expect(fetcher).not.toHaveBeenCalled();

  const replay = await post(path, proof, credential.token, env.DB,
   {...portableFlags,...override,APNS_SANDBOX_PRIVATE_KEY:providerKey});
  expect(replay.status).toBe(403);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("does not send a production alert with the existing sandbox signer", async () => {
  await preparePortable("production");
  const moment = await consume();
  const unconfigured = {APNS_PRODUCTION_PRIVATE_KEY:""};
  const momentResponse = await post("moments/outbound/ios/dispatch",moment,credential.token,env.DB,
   {...portableFlags,...unconfigured});
  expect(momentResponse.status).toBe(503);

  await commitAlertChoice("ask_dj");
  const original = askDJOriginal({kind:"history",history_revision:32,client_message_id:askDJMessageID,needs_confirmation:false});
  const askDJ = await issueAskDJ(original);
  const askDJResponse = await post(askDJOutboundPath+"/dispatch",askDJ,credential.token,env.DB,
   {...askDJFlags,...unconfigured});
  expect(askDJResponse.status).toBe(503);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("will not convert a bare installation, provisional pairing or missing opt-in to a grant", async () => {
  const finishPair = await pair("sandbox", false);
  expect((await challenge()).status).toBe(403);
  await finishPair();
  const proof = await consume();
  expect((await postPortable("moments/outbound/ios/dispatch", proof)).status).toBe(403);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("does not send to a registration in a different APNs environment", async () => {
  await preparePortable();
  const proof = await consume();
  await env.DB.prepare("UPDATE registrations SET apns_environment='production'").run();
  const result = await postPortable("moments/outbound/ios/dispatch", proof);
  expect(result.status).toBe(403);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("rejects owner, device, credential and Watch scope substitutions", async () => {
  await (await pair())();
  expect((await challenge("ios", {...event, ha_user_hash: "f".repeat(64)})).status).toBe(403);
  expect((await challenge("ios", {...event, device_id: "djconnect-ios-MNOPQRSTUVWX"})).status).toBe(403);
  const other = await issueInstallToken(env.DB, {ha_install_id: installation});
  expect((await challenge("ios", event, other.token)).status).toBe(403);
  expect((await challenge("macos", {...event, device_id: "djconnect-macos-ABCDEFGHIJKL"})).status).toBe(404);
  expect((await challenge("watchos", {...event, device_id: "djconnect-watchos-ABCDEFGHIJKL"})).status).toBe(404);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it.each([
  "UPDATE native_paired_transport_originals SET retired=1",
  "UPDATE ordinary_host_wake_distributions SET retired=1",
  "UPDATE install_tokens SET disabled=1",
  "UPDATE registrations SET categories_json='[]'",
  "UPDATE registrations SET apns_token_nonce='changed-after-decryption'",
  "UPDATE registrations SET moment_opt_in_at_ms=moment_opt_in_at_ms+1",
  "UPDATE ordinary_alert_profile_bindings SET recipient_generation=recipient_generation+1",
 ])("rechecks pairing, credential and channel together immediately before fetch: %s", async mutation => {
  await preparePortable();
  const proof = await consume();
  const mutate = vi.fn(async () => env.DB.prepare(mutation).run());
  const result = await postPortable("moments/outbound/ios/dispatch", proof, credential.token, beforeFinalRead(mutate));
  expect(mutate).toHaveBeenCalledOnce();
  expect(await result.json()).toMatchObject({state:"unknown", provider_status:null});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("preserves Ask DJ and withholds an already challenged Moment after the owner withdraws consent", async () => {
  const moment=await preparePortable();
  const ask=await commitAlertChoice("ask_dj");
  const proof = await consume();
  await commitAlertChoice(CATEGORY,"withdraw",receiptRef(moment));
  expect(await env.DB.prepare("SELECT state,consent_generation FROM ordinary_alert_consent_receipts WHERE channel='ask_dj'").first())
   .toEqual({state:"registered",consent_generation:ask.consent_generation});
  expect((await postPortable("moments/outbound/ios/dispatch", proof)).status).toBe(403);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it.each([false,true])("fences an ordinary Moment withdrawal at the final provider read, re-opt-in=%s", async reopt => {
  const moment=await preparePortable();
  const proof=await consume();
  const mutate=vi.fn(async()=>{
   const off=await commitAlertChoice(CATEGORY,"withdraw",receiptRef(moment));
   if(reopt) await commitAlertChoice(CATEGORY,"register",receiptRef(off));
  });
  const result=await postPortable("moments/outbound/ios/dispatch",proof,credential.token,beforeFinalRead(mutate));
  expect(mutate).toHaveBeenCalledOnce();
  expect(await result.json()).toMatchObject({state:"unknown",provider_status:null});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("does not deliver a legacy Moment or a historical publication using a new ordinary decision", async () => {
  await (await pair())();
  const old=await consume();
  expect((await postPortable("moments/outbound/ios/dispatch",old)).status).toBe(403);
  await commitAlertChoice(CATEGORY);
  event={...event,event_id:"historical-moment"};
  const historical=await consume();
  const rejected=await postPortable("moments/outbound/ios/dispatch",historical);
  expect(rejected.status).toBe(409);
  expect(await rejected.json()).toMatchObject({error:"moment_historical"});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("requires independent ordinary Ask DJ and private-readback choices without claiming unrelated legacy channels", async () => {
  await preparePortable("production");
  const registration=(await env.DB.prepare("SELECT * FROM registrations").first<Registration>())!;
  const producer={credentialId:credential.id,transportOperationId:op,pairingGeneration:generation,profileBinding:owner};
  const publicAsk={channel:"ask_dj",privateReply:false} as const;
  const privateAsk={channel:"ask_dj",privateReply:true} as const;
  expect(await hasOrdinaryAskDJDecision(env.DB,registration)).toBe(false);
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,publicAsk,registration)).toBeNull();
  const ordinary=await issueAlertHttp({...await alertOriginal("ask_dj"),private_reply_readback:false});
  const outcome=await postAlert("",{proof:ordinary,apns_token:alertToken});
  expect(outcome.status).toBe(200);
  const previous=await outcome.json<AlertReceipt>();
  expect(await hasOrdinaryAskDJDecision(env.DB,registration)).toBe(true);
  expect(await hasOrdinaryAskDJDecision(env.DB,{...registration,client_type:"macos"})).toBe(false);
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,publicAsk,registration)).not.toBeNull();
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,privateAsk,registration)).toBeNull();
  const permitted=await commitAlertChoice("ask_dj","register",receiptRef(previous));
  const admitted=await admitOrdinaryAlertDelivery(env.DB,producer,privateAsk,registration);
  expect(admitted).not.toBeNull();
  expect(await admitOrdinaryAlertDelivery(env.DB,{...producer,profileBinding:"5".repeat(64)},privateAsk,registration)).toBeNull();
  const {sql,values}=admitted!.providerFence;
  expect(await env.DB.prepare("SELECT 1 WHERE "+sql).bind(...values).first()).not.toBeNull();
  await commitAlertChoice("ask_dj","withdraw",receiptRef(permitted));
  expect(await env.DB.prepare("SELECT 1 WHERE "+sql).bind(...values).first()).toBeNull();
  expect(await hasOrdinaryAskDJDecision(env.DB,registration)).toBe(true);
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,{channel:CATEGORY},registration)).not.toBeNull();
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("keeps the portable route closed by default and leaves the existing Moments route available to its authority", async () => {
  await (await pair())();
  const body = {version: 1, event, transport_operation_id: op};
  for (const flags of [
   {NATIVE_PAIRED_TRANSPORT_ENABLED: "", ORDINARY_MOMENTS_ENABLED: ""},
   {NATIVE_PAIRED_TRANSPORT_ENABLED: "1", ORDINARY_MOMENTS_ENABLED: ""},
   {NATIVE_PAIRED_TRANSPORT_ENABLED: "", ORDINARY_MOMENTS_ENABLED: "1"},
   {NATIVE_PAIRED_TRANSPORT_ENABLED:"1", ORDINARY_MOMENTS_ENABLED:"1", ORDINARY_ALERT_CONSENT_ENABLED:""},
  ]) {
   const result = await post("moments/outbound/ios/challenge", body, credential.token, env.DB, flags);
   expect(result.status).toBe(503);
   expect(await result.json()).toMatchObject({error: "moment_unavailable"});
  }
  const legacy = await post("moments/ios", event, "not-an-installation-credential");
  expect(legacy.status).toBe(401);
  expect(await legacy.json()).toMatchObject({error: "moment_install_auth"});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it.each(["sandbox","production"] as const)("commits exact mobile preferences in %s and isolates same-token re-opt-in", async realm => {
  await (await pair(realm))();
  const registry=createOrdinaryAlertConsentRegistry(env.DB);
  const ask=await registry.apply(credential.token,await alertProof(registry,await alertOriginal("ask_dj")),alertToken,signal());
  const moment=await registry.apply(credential.token,await alertProof(registry,await alertOriginal(CATEGORY)),alertToken,signal());
  expect(ask.registration_id).toBe(moment.registration_id);
  expect(ask.consent_generation).not.toBe(moment.consent_generation);
  const previous=receiptRef(ask);
  const stale=await alertProof(registry,await alertOriginal("ask_dj","withdraw",previous));
  const reopt=await alertProof(registry,await alertOriginal("ask_dj","register",previous));
  const [fresh]=await Promise.allSettled([
   registry.apply(credential.token,reopt,alertToken,signal()),
   registry.apply(credential.token,stale,undefined,signal()),
  ]);
  expect(fresh.status).toBe("fulfilled");
  if (fresh.status!=="fulfilled") throw fresh.reason;
  expect(fresh.value).toMatchObject({state:"registered",registration_id:ask.registration_id});
  expect(fresh.value.consent_generation).not.toBe(ask.consent_generation);
  await expect(registry.apply(credential.token,stale,undefined,signal())).rejects.toMatchObject({status:409});
  expect(await env.DB.prepare("SELECT channel,state,consent_generation FROM ordinary_alert_consent_receipts WHERE "
   +"sequence IN (SELECT max(sequence) FROM ordinary_alert_consent_receipts GROUP BY channel) ORDER BY channel").all())
   .toMatchObject({results:[
    {channel:"ask_dj",state:"registered",consent_generation:fresh.value.consent_generation},
    {channel:CATEGORY,state:"registered",consent_generation:moment.consent_generation},
   ]});
  expect(await env.DB.prepare("SELECT categories_json,apns_token FROM registrations").first())
   .toEqual({categories_json:'["ask_dj","dj_moments_v1"]',apns_token:null});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("recovers an exact lost acknowledgement while spending both nonce and operation once", async () => {
  await (await pair())();
  const registry=createOrdinaryAlertConsentRegistry(env.DB);
  const proof=await alertProof(registry,await alertOriginal("ask_dj"));
  const attempts=await Promise.allSettled([1,2].map(()=>registry.apply(credential.token,proof,alertToken,signal())));
  expect(attempts.map(({status})=>status).sort()).toEqual(["fulfilled","rejected"]);
  const result=attempts.find(attempt=>attempt.status==="fulfilled");
  expect(await registry.readback(credential.token,proof,signal())).toEqual(result?.value);
  await expect(registry.issue(credential.token,proof.original,signal())).rejects.toMatchObject({status:409});
  const ref=receiptRef(result!.value);
  const withdrawal=await alertProof(registry,await alertOriginal("ask_dj","withdraw",ref));
  await expect(registry.apply(credential.token,withdrawal,alertToken,signal())).rejects.toMatchObject({status:403});
  const removed=await registry.apply(credential.token,withdrawal,undefined,signal());
  expect(removed).toMatchObject({...ref,state:"withdrawn",channel:"ask_dj"});
  expect(await registry.readback(credential.token,withdrawal,signal())).toEqual(removed);
  await expect(registry.readback(credential.token,proof,signal())).rejects.toMatchObject({status:403});
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_consent_receipts").first()).toEqual({n:2});
  const closed=await post("native/installation/alerts/consent",withdrawal);
  expect(closed.status).toBe(503);
 });

 it("requires the signed Profile and APNs realm of the exact registration and rejects other owners", async () => {
  await (await pair())();
  const registry=createOrdinaryAlertConsentRegistry(env.DB);
  const original=await alertOriginal("ask_dj");
  const sibling=await issueInstallToken(env.DB,{ha_install_id:installation});
  for (const items of [
   {profile_binding:"8".repeat(64)},{device_id:"djconnect-ios-MNOPQRSTUVWX"},
   {apns_environment:"production"},{ha_install_id:"different-install"},
   {client_type:"macos"},{client_type:"watchos"},{install_credential_id:sibling.id},
  ]) await expect(registry.issue(credential.token,{...original,...items},signal())).rejects.toBeDefined();
  await expect(registry.issue(sibling.token,original,signal())).rejects.toMatchObject({status:403});
  const proof=await alertProof(registry,original);
  await expect(registry.apply(credential.token,proof,"different-token",signal())).rejects.toMatchObject({status:403});
  await env.DB.prepare("UPDATE registrations SET moment_owner_hash=NULL").run();
  await expect(registry.apply(credential.token,proof,alertToken,signal())).rejects.toMatchObject({status:403});
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_consent_receipts").first()).toEqual({n:0});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it.each([
  "UPDATE native_paired_transport_originals SET retired=1",
  "UPDATE ordinary_host_wake_distributions SET retired=1",
  "UPDATE registrations SET moment_owner_hash=NULL",
  "UPDATE registrations SET apns_token_key_version='different-provider-key-version'",
 ])("rechecks the retained grant inside the durable consent write if %s", async mutation => {
  await (await pair())();
  const registry=createOrdinaryAlertConsentRegistry(env.DB);
  const proof=await alertProof(registry,await alertOriginal("ask_dj"));
  const db=new Proxy(env.DB,{get(target,key) {
   if (key==="batch") return async (batch:D1PreparedStatement[])=>{
    await target.prepare(mutation).run();
    return target.batch(batch);
   };
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  await expect(createOrdinaryAlertConsentRegistry(db).apply(credential.token,proof,alertToken,signal()))
   .rejects.toMatchObject({status:409});
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_consent_receipts").first()).toEqual({n:0});
 });

 it("binds an Ask DJ-only iOS registration through HTTP and withdraws by opaque receipt", async () => {
  await (await pair("production",false))();
  const original=await alertOriginal("ask_dj");
  expect((await post(alertPath+"/challenge",original)).status).toBe(503);
  expect((await post(alertPath+"/challenge",original,credential.token,env.DB,
   {ORDINARY_ALERT_CONSENT_ENABLED:"1",NATIVE_PAIRED_TRANSPORT_ENABLED:"0"})).status).toBe(503);
  const proof=await issueAlertHttp(original);
  expect((await postAlert("",{proof,apns_token:"different-token"})).status).toBe(403);
  const attempts=await Promise.all([1,2].map(()=>postAlert("",{proof,apns_token:alertToken})));
  expect(attempts.map(({status})=>status).sort()).toEqual([200,409]);
  const inserted=await attempts.find(({status})=>status===200)!.json<AlertReceipt>();
  const ref=receiptRef(inserted);
  expect(await (await postAlert("/status",proof)).json()).toEqual(inserted);
  expect(await env.DB.prepare("SELECT registration_id,profile_binding,apns_environment FROM ordinary_alert_profile_bindings").first())
   .toEqual({registration_id:ref.registration_id,profile_binding:owner,apns_environment:"production"});
  const withdrawal=await issueAlertHttp(await alertOriginal("ask_dj","withdraw",ref));
  expect((await postAlert("",{proof:withdrawal,apns_token:alertToken})).status).toBe(403);
  const removed=await postAlert("",{proof:withdrawal});
  expect(removed.status).toBe(200);
  expect(await removed.json()).toMatchObject({...ref,state:"withdrawn",channel:"ask_dj"});
  expect((await postAlert("/status",proof)).status).toBe(403);
  expect(await env.DB.prepare("SELECT categories_json,moment_owner_hash,apns_token FROM registrations").first())
   .toEqual({categories_json:'["ask_dj"]',moment_owner_hash:null,apns_token:null});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("requires the exact paired Profile, iOS identity, realm and encrypted recipient incarnation", async () => {
  await (await pair("production",false))();
  const original=await alertOriginal("ask_dj");
  const sibling=await issueInstallToken(env.DB,{ha_install_id:installation});
  for (const change of [{profile_binding:"8".repeat(64)},{device_id:"djconnect-ios-MNOPQRSTUVWX"},
   {apns_environment:"sandbox"},{ha_install_id:"different-install"}]) {
   expect((await postAlert("/challenge",{...original,...change})).status).toBe(403);
  }
  expect((await postAlert("/challenge",original,sibling.token)).status).toBe(403);
  const old=await issueAlertHttp(original);
  await registerConsent(false);
  expect((await postAlert("",{proof:old,apns_token:alertToken})).status).toBe(409);
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_profile_bindings").first()).toEqual({n:0});

  const proof=await issueAlertHttp(await alertOriginal("ask_dj"));
  const replaced=new Proxy(env.DB,{get(target,key) {
   if (key==="batch") return async (batch:D1PreparedStatement[])=>{
    await target.prepare("UPDATE native_paired_transport_originals SET retired=1").run();
    return target.batch(batch);
   };
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  expect((await postAlert("",{proof,apns_token:alertToken},credential.token,replaced)).status).toBe(409);
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_profile_bindings").first()).toEqual({n:0});
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_consent_receipts").first()).toEqual({n:0});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("rejects competing registered pairings and a different replacement Profile for an already bound recipient", async () => {
  await (await pair("production",false))();
  const proof=await issueAlertHttp(await alertOriginal("ask_dj"));
  const committed=await postAlert("",{proof,apns_token:alertToken});
  expect(committed.status).toBe(200);
  core=await crypto.subtle.generateKey(keys,true,["sign","verify"]);
  const newPair={operation:"replacement-operation",generation:"replacement-generation",profile:"5".repeat(64),pair:"3".repeat(64)};
  await (await pair("production",false,newPair))();
  expect((await postAlert("/challenge",await alertOriginal("ask_dj"))).status).toBe(409);
  expect((await post("native/installation/transport/retire",{version:1,operation_id:op,pair_binding:"b".repeat(64)})).status).toBe(200);
  const attempting={...await alertOriginal("ask_dj"),transport_operation_id:newPair.operation,
   pairing_generation:newPair.generation,profile_binding:newPair.profile};
  expect((await postAlert("/challenge",attempting)).status).toBe(403);
  expect((await postAlert("/status",proof)).status).toBe(403);
  expect(await env.DB.prepare("SELECT profile_binding FROM ordinary_alert_profile_bindings").first())
   .toEqual({profile_binding:owner});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it.each(["sandbox","production"] as const)("rotates the %s recipient and preserves both channel decisions", async realm => {
  await (await pair(realm))();
  const ask=await commitAlertChoice("ask_dj");
  const moment=await commitAlertChoice(CATEGORY);
  const removed=await commitAlertChoice(CATEGORY,"withdraw",receiptRef(moment));
  const oldWithdrawal=await issueAlertHttp(await alertOriginal("ask_dj","withdraw",receiptRef(ask)));
  const decisions=() => env.DB.prepare("SELECT * FROM ordinary_alert_consent_receipts ORDER BY sequence").all();
  const before=await decisions();
  const replacement="f".repeat(64);
  await registerConsent(true,replacement);
  const original=await rotationOriginal(ask.registration_id,replacement);
  expect((await post(alertPath+"/challenge",original)).status).toBe(503);
  for (const change of [{profile_binding:"8".repeat(64)},{device_id:"djconnect-ios-MNOPQRSTUVWX"},
   {apns_environment:realm==="sandbox"?"production":"sandbox"},{previous_registration_id:"outdated-receipt"},
   {pairing_generation:"different-pair-generation"},{transport_operation_id:"another-pair"}]) {
   expect((await postAlert("/challenge",{...original,...change})).status).toBe(403);
  }
  const proof=await issueAlertHttp(original);
  expect((await postAlert("",{proof,apns_token:alertToken})).status).toBe(403);
  const attempts=await Promise.all([1,2].map(()=>postAlert("",{proof,apns_token:replacement})));
  expect(attempts.map(({status})=>status).filter(status=>status===200)).toHaveLength(1);
  expect(attempts.filter(({status})=>status!==200).every(({status})=>status===403 || status===409)).toBe(true);
  const committed=await attempts.find(({status})=>status===200)!.json<{registration_id:string,recipient_generation:number}>();
  const newRow=await env.DB.prepare("SELECT id,apns_token_hash,apns_token FROM registrations").first();
  expect(committed).toMatchObject({state:"rotated",registration_id:newRow?.id,recipient_generation:2});
  expect(committed.registration_id).not.toBe(ask.registration_id);
  expect(newRow).toMatchObject({apns_token_hash:await sha256Hex(replacement),apns_token:null});
  expect(await (await postAlert("/status",proof)).json()).toEqual(committed);
  expect((await decisions()).results).toEqual(before.results);
  const askWithdrawal=await postAlert("",{proof:oldWithdrawal});
  expect(askWithdrawal.status).toBe(200);
  expect(await askWithdrawal.json()).toMatchObject({registration_id:ask.registration_id,state:"withdrawn",consent_generation:ask.consent_generation});
  expect(await env.DB.prepare("SELECT state,consent_generation FROM ordinary_alert_consent_receipts WHERE channel=? ORDER BY sequence DESC LIMIT 1")
   .bind(CATEGORY).first()).toEqual({state:"withdrawn",consent_generation:removed.consent_generation});
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_recipient_rotations").first()).toEqual({n:1});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("recovers lost A-to-B rotation and OFF receipts after ordinary registration has already moved to C", async () => {
  await (await pair("production",false))();
  const register=await issueAlertHttp(await alertOriginal("ask_dj"));
  expect((await postAlert("",{proof:register,apns_token:alertToken})).status).toBe(200);
  const tokenB="f".repeat(64),tokenC="c".repeat(64);
  await registerConsent(false,tokenB);
  const statusA=await postAlert("/status",register);
  expect(statusA.status).toBe(200);
  const receiptA=await statusA.json<AlertReceipt>();
  expect(await env.DB.prepare("SELECT 1 FROM registrations WHERE id=?").bind(receiptA.registration_id).first()).toBeNull();
  const off=await issueAlertHttp(await alertOriginal("ask_dj","withdraw",receiptRef(receiptA)));
  expect((await postAlert("",{proof:off})).status).toBe(200);
  const unreadyOptIn={...await alertOriginal("ask_dj","register",receiptRef(receiptA)),apns_token_sha256:await sha256Hex(tokenB)};
  expect((await postAlert("/challenge",unreadyOptIn)).status).toBe(403);

  const rotateB=await issueAlertHttp(await rotationOriginal(receiptA.registration_id,tokenB));
  expect((await postAlert("",{proof:rotateB,apns_token:tokenB})).status).toBe(200);
  await registerConsent(false,tokenC);
  const statusB=await postAlert("/status",rotateB);
  expect(statusB.status).toBe(200);
  const receiptB=await statusB.json<{state:string,registration_id:string,recipient_generation:number}>();
  expect(receiptB).toMatchObject({state:"rotated",recipient_generation:2});
  expect(await env.DB.prepare("SELECT 1 FROM registrations WHERE id=?").bind(receiptB.registration_id).first()).toBeNull();
  const rotateC=await issueAlertHttp(await rotationOriginal(receiptB.registration_id,tokenC));
  const statusC=await postAlert("",{proof:rotateC,apns_token:tokenC});
  expect(statusC.status).toBe(200);
  expect(await statusC.json()).toMatchObject({state:"rotated",recipient_generation:3});
  expect((await postAlert("/status",rotateB)).status).toBe(403);
  expect((await postAlert("/status",register)).status).toBe(403);
  const offStatus=await postAlert("/status",off);
  expect(offStatus.status).toBe(200);
  expect(await offStatus.json()).toMatchObject({...receiptRef(receiptA),state:"withdrawn"});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("rejects the old signed choice if a newer encrypted token arrives before commit", async () => {
  await (await pair("production",false))();
  const ask=await commitAlertChoice("ask_dj");
  const first="a".repeat(64),latest="b".repeat(64);
  await registerConsent(false,first);
  const oldProof=await issueAlertHttp(await rotationOriginal(ask.registration_id,first));
  const racing=new Proxy(env.DB,{get(target,key) {
   if (key==="batch") return async (batch:D1PreparedStatement[])=>{
    await registerConsent(false,latest);
    return target.batch(batch);
   };
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  expect((await postAlert("",{proof:oldProof,apns_token:first},credential.token,racing)).status).toBe(409);
  expect(await env.DB.prepare("SELECT registration_id,recipient_generation FROM ordinary_alert_profile_bindings").first())
   .toEqual({registration_id:ask.registration_id,recipient_generation:1});
  const newProof=await issueAlertHttp(await rotationOriginal(ask.registration_id,latest));
  const results=await Promise.all([postAlert("",{proof:oldProof,apns_token:first}),postAlert("",{proof:newProof,apns_token:latest})]);
  expect(results.map(({status})=>status)).toEqual([403,200]);
  const second=await results[1]!.json<{registration_id:string}>();
  expect((await postAlert("/status",oldProof)).status).toBe(403);
  expect((await postAlert("/status",newProof)).status).toBe(200);
  const thirdToken="c".repeat(64);
  await registerConsent(false,thirdToken);
  const third=await issueAlertHttp(await rotationOriginal(second.registration_id,thirdToken));
  const response=await postAlert("",{proof:third,apns_token:thirdToken});
  expect(response.status).toBe(200);
  expect(await response.json()).toMatchObject({state:"rotated",recipient_generation:3});
  expect((await postAlert("/status",newProof)).status).toBe(403);
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_recipient_rotations").first()).toEqual({n:2});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("reacquires an unregistered same-token recipient and keeps both decisions OFF until explicit re-opt-in", async () => {
  await (await pair("production"))();
  const ask=await commitAlertChoice("ask_dj");
  const moment=await commitAlertChoice(CATEGORY);
  const offAsk=await commitAlertChoice("ask_dj","withdraw",receiptRef(ask));
  const offMoment=await commitAlertChoice(CATEGORY,"withdraw",receiptRef(moment));
  const remove = async (registration_id:string) => {
   const response=await post("unregister",{ha_install_id:installation,device_id:device,client_type:"ios",registration_id});
   expect(response.status).toBe(200);
   expect(await response.json()).toMatchObject({disabled:1});
  };
  expect((await postAlert("/challenge",await rotationOriginal(ask.registration_id,alertToken))).status).toBe(403);
  await remove(ask.registration_id);
  await registerConsent(true);
  const previousCandidate=(await env.DB.prepare("SELECT id FROM registrations").first<{id:string}>())!;
  expect(previousCandidate.id).not.toBe(ask.registration_id);
  const stale=await issueAlertHttp(await rotationOriginal(ask.registration_id,alertToken));
  await remove(previousCandidate.id);
  await registerConsent(true);
  expect((await postAlert("",{proof:stale,apns_token:alertToken})).status).toBe(409);
  expect((await postAlert("/challenge",await alertOriginal("ask_dj","register",receiptRef(offAsk)))).status).toBe(403);

  const renewed=await issueAlertHttp(await rotationOriginal(ask.registration_id,alertToken));
  const response=await postAlert("",{proof:renewed,apns_token:alertToken});
  expect(response.status).toBe(200);
  const target=await response.json<{registration_id:string,recipient_generation:number}>();
  const exactRow=await env.DB.prepare("SELECT id,apns_token_hash,apns_token FROM registrations").first();
  expect(target).toMatchObject({state:"rotated",registration_id:exactRow?.id,recipient_generation:2});
  expect(exactRow).toMatchObject({apns_token_hash:await sha256Hex(alertToken),apns_token:null});
  expect(await (await postAlert("/status",renewed)).json()).toEqual(target);
  const currentChoices=() => env.DB.prepare("SELECT channel,state,consent_generation FROM ordinary_alert_consent_receipts"
   +" WHERE sequence IN (SELECT max(sequence) FROM ordinary_alert_consent_receipts GROUP BY channel) ORDER BY channel").all();
  expect((await currentChoices()).results).toEqual([
   {channel:"ask_dj",state:"withdrawn",consent_generation:offAsk.consent_generation},
   {channel:CATEGORY,state:"withdrawn",consent_generation:offMoment.consent_generation},
  ]);
  const registration=(await env.DB.prepare("SELECT * FROM registrations").first<Registration>())!;
  const producer={credentialId:credential.id,transportOperationId:op,pairingGeneration:generation,profileBinding:owner};
  const askDelivery={channel:"ask_dj",privateReply:true} as const;
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,askDelivery,registration)).toBeNull();
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,{channel:CATEGORY},registration)).toBeNull();
  const reopt=await commitAlertChoice("ask_dj","register",receiptRef(offAsk));
  expect(reopt).toMatchObject({registration_id:target.registration_id,state:"registered",channel:"ask_dj"});
  expect(reopt.consent_generation).not.toBe(offAsk.consent_generation);
  expect((await currentChoices()).results).toEqual([
   {channel:"ask_dj",state:"registered",consent_generation:reopt.consent_generation},
   {channel:CATEGORY,state:"withdrawn",consent_generation:offMoment.consent_generation},
  ]);
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,askDelivery,registration)).not.toBeNull();
  expect(await admitOrdinaryAlertDelivery(env.DB,producer,{channel:CATEGORY},registration)).toBeNull();
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("rechecks pairing revocation inside the rotation transaction", async () => {
  await (await pair("production",false))();
  const ask=await commitAlertChoice("ask_dj");
  const replacement="f".repeat(64);
  await registerConsent(false,replacement);
  const proof=await issueAlertHttp(await rotationOriginal(ask.registration_id,replacement));
  const retiring=new Proxy(env.DB,{get(target,key) {
   if (key==="batch") return async (batch:D1PreparedStatement[])=>{
    expect((await post("native/installation/transport/retire",{version:1,operation_id:op,pair_binding:"b".repeat(64)})).status).toBe(200);
    return target.batch(batch);
   };
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  expect((await postAlert("",{proof,apns_token:replacement},credential.token,retiring)).status).toBe(409);
  expect((await postAlert("/status",proof)).status).toBe(403);
  expect(await env.DB.prepare("SELECT registration_id,recipient_generation FROM ordinary_alert_profile_bindings").first())
   .toEqual({registration_id:ask.registration_id,recipient_generation:1});
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_alert_recipient_rotations").first()).toEqual({n:0});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("accepts one exact Ask DJ history notification and reads back after APNs token replacement", async () => {
  await (await pair("production",false))();
  await commitAlertChoice("ask_dj");
  const original=askDJOriginal({kind:"history",history_revision:42,needs_confirmation:true,client_message_id:askDJMessageID});
  expect((await post(askDJOutboundPath+"/challenge",original)).status).toBe(503);
  expect((await postAskDJ("/challenge",{...original,profile_binding:"8".repeat(64)})).status).toBe(403);
  expect((await postAskDJ("/challenge",{...original,device_id:"djconnect-ios-MNOPQRSTUVWX"})).status).toBe(403);
  const proof=await issueAskDJ(original);
  expect(proof.challenge).toMatchObject({version:1,audience:"djconnect-ordinary-ask-dj-outbound"});
  expect((await postAskDJ("/challenge",original)).status).toBe(409);
  expect((await postAskDJ("/status",proof)).status).toBe(403);
  const unrelated=await crypto.subtle.generateKey(keys,true,["sign","verify"]);
  const wrongSignature=await crypto.subtle.sign(signatureAlgorithm,unrelated.privateKey,
   ordinaryAskDJSigningBytes(proof.challenge,original));
  expect((await postAskDJ("/dispatch",{...proof,core_signature_b64url:base64Url(wrongSignature)})).status).toBe(403);
  expect(fetcher).not.toHaveBeenCalled();
  const distribution=await Promise.all([postAskDJ("/dispatch",proof),postAskDJ("/dispatch",proof)]);
  expect(distribution.map(({status})=>status).sort()).toEqual([200,409]);
  const accepted={version:1,state:"provider_accepted",provider_status:200};
  expect(await distribution.find(({status})=>status===200)!.json()).toEqual(accepted);
  expect(fetcher).toHaveBeenCalledOnce();
  const [endpoint,options]=fetcher.mock.calls[0]!;
  expect(String(endpoint)).toBe("https://api.push.apple.com/3/device/"+alertToken);
  expect(JSON.parse(String(options?.body))).toEqual({
   aps:{alert:{title:"Ask DJ",body:"Ask DJ is waiting for your choice."},sound:"default","thread-id":"ask-dj","interruption-level":"active"},
   event_type:"ask_dj_confirm",history_revision:"42",client_message_id:askDJMessageID,open_target:"ask_dj",
  });
  expect((await postAskDJ("/challenge",{...original,notification:{...original.notification,needs_confirmation:false}})).status).toBe(409);
  await registerConsent(false,"f".repeat(64));
  expect(await (await postAskDJ("/status",proof)).json()).toEqual(accepted);
  expect(fetcher).toHaveBeenCalledOnce();
  const stored=await env.DB.prepare("SELECT * FROM ordinary_ask_dj_deliveries").all();
  expect(JSON.stringify(stored.results)).not.toContain(askDJMessageID);
  expect(JSON.stringify(stored.results)).not.toContain(proof.challenge.nonce);
 });

 it("requires the separate private-reply choice and keeps the original UUID and deadline", async () => {
  await (await pair("sandbox",false))();
  const ordinaryProof=await issueAlertHttp({...await alertOriginal("ask_dj"),private_reply_readback:false});
  const publicChoice=await postAlert("",{proof:ordinaryProof,apns_token:alertToken});
  expect(publicChoice.status).toBe(200);
  const previous=await publicChoice.json<AlertReceipt>();
  const early=askDJOriginal({kind:"private_reply",client_message_id:askDJMessageID});
  expect((await postAskDJ("/challenge",early)).status).toBe(403);
  await commitAlertChoice("ask_dj","register",receiptRef(previous));
  const original=askDJOriginal({kind:"private_reply",client_message_id:askDJMessageID});
  expect((await postAskDJ("/challenge",{...original,notification:{...original.notification,history_revision:2}})).status).toBe(400);
  expect((await postAskDJ("/challenge",{...original,notification:{...original.notification,client_message_id:"not-an-id"}})).status).toBe(400);
  const proof=await issueAskDJ(original);
  const sent=await postAskDJ("/dispatch",proof);
  expect(sent.status).toBe(200);
  expect(await sent.json()).toMatchObject({state:"provider_accepted",provider_status:200});
  expect(fetcher).toHaveBeenCalledOnce();
  const [endpoint,options]=fetcher.mock.calls[0]!;
  const expires=original.expires_at_ms/1000;
  expect(String(endpoint)).toBe("https://api.sandbox.push.apple.com/3/device/"+alertToken);
  expect(new Headers(options?.headers).get("apns-expiration")).toBe(String(expires));
  expect(JSON.parse(String(options?.body))).toEqual({
   aps:{alert:{title:"Ask DJ",body:"Ask DJ has replied."},sound:"default","thread-id":"ask-dj","interruption-level":"active"},
   event_type:"ask_dj_response",open_target:"ask_dj_private",client_message_id:askDJMessageID,private_reply_expires_at:expires,
  });
 });

 it("re-admits only bounded Ask DJ retries for the original signed recipient", async () => {
  await (await pair("production",false))();
  await commitAlertChoice("ask_dj");
  const original=askDJOriginal({kind:"history",history_revision:9,needs_confirmation:false,client_message_id:null});
  const issue=async()=>{
   const response=await retryAskDJ("/challenge",original);
   expect(response.status).toBe(200);
   return signAskDJ(original,await response.json<AskDJChallenge>());
  };
  let proof=await issue();
  for (const status of [503,429]) {
   fetcher.mockResolvedValueOnce(Response.json({reason:"ServiceUnavailable"},{status}));
   const first=await retryAskDJ("/dispatch",proof);
   expect(first.status).toBe(200);
   const result=await first.json<{version:number;state:string;provider_status:number;retry_at_ms:number}>();
   expect(result).toMatchObject({version:1,state:"provider_rejected",provider_status:status});
   expect(result.retry_at_ms).toBeLessThan(original.expires_at_ms);
   expect(await (await retryAskDJ("/status",proof)).json()).toEqual(result);
   expect(await (await postAskDJ("/status",proof)).json()).toEqual({version:1,state:"provider_rejected",provider_status:status});
   expect((await retryAskDJ("/challenge",original)).status).toBe(409);
   await vi.waitFor(()=>expect(Date.now()).toBeGreaterThanOrEqual(result.retry_at_ms),{timeout:3000});
   expect((await retryAskDJ("/challenge",{...original,notification:{...original.notification,needs_confirmation:true}})).status).toBe(409);
   const replacement=await issue();
   expect(replacement.challenge.nonce).not.toBe(proof.challenge.nonce);
   expect(replacement.challenge.deadline_ms).toBeLessThanOrEqual(original.expires_at_ms);
   expect((await retryAskDJ("/dispatch",proof)).status).toBe(409);
   proof=replacement;
  }
  fetcher.mockResolvedValueOnce(Response.json({reason:"ServiceUnavailable"},{status:503}));
  const last=await retryAskDJ("/dispatch",proof);
  expect(await last.json()).toEqual({version:1,state:"provider_rejected",provider_status:503});
  expect((await retryAskDJ("/challenge",original)).status).toBe(409);
  expect(fetcher).toHaveBeenCalledTimes(3);
 },8000);

 it("does not retarget an Ask DJ retry after an exact signed token rotation", async () => {
  await (await pair("production"))();
  const choice=await commitAlertChoice("ask_dj");
  const original=askDJOriginal({kind:"history",history_revision:9,needs_confirmation:false,client_message_id:null});
  const challenge=await retryAskDJ("/challenge",original);
  expect(challenge.status).toBe(200);
  const proof=await signAskDJ(original,await challenge.json<AskDJChallenge>());
  fetcher.mockResolvedValueOnce(Response.json({reason:"ServiceUnavailable"},{status:503}));
  const known=await retryAskDJ("/dispatch",proof);
  const {retry_at_ms}=await known.json<{retry_at_ms:number}>();

  const token="f".repeat(64);
  await registerConsent(true,token);
  const rotate=await issueAlertHttp(await rotationOriginal(choice.registration_id,token));
  expect((await postAlert("",{proof:rotate,apns_token:token})).status).toBe(200);
  await vi.waitFor(()=>expect(Date.now()).toBeGreaterThanOrEqual(retry_at_ms),{timeout:3000});
  expect((await retryAskDJ("/challenge",original)).status).toBe(409);
  expect(fetcher).toHaveBeenCalledOnce();
 });

 it("retains one-shot Ask DJ behavior when the optional retry migration is unavailable", async () => {
  await (await pair("production",false))();
  await commitAlertChoice("ask_dj");
  const original=askDJOriginal({kind:"history",history_revision:99,needs_confirmation:false,client_message_id:null});
  const oldSchema=new Proxy(env.DB,{get(target,key) {
   if (key==="prepare") return (sql:string)=>sql.includes("pragma_table_info") ?
    {first:async()=>0} : target.prepare(sql);
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  const stale=await retryAskDJ("/challenge",original,oldSchema);
  expect(stale.status).toBe(200);
  const proof=await signAskDJ(original,await stale.json<AskDJChallenge>());
  fetcher.mockResolvedValueOnce(Response.json({reason:"ServiceUnavailable"},{status:503}));
  expect(await (await retryAskDJ("/dispatch",proof,oldSchema)).json()).toEqual({
   version:1,state:"provider_rejected",provider_status:503,
  });
  expect((await retryAskDJ("/challenge",original,oldSchema)).status).toBe(409);
  expect(fetcher).toHaveBeenCalledOnce();
 });

 it("cannot retry an Ask DJ operation whose provider submission has an uncertain outcome", async () => {
  await (await pair())();
  await commitAlertChoice("ask_dj");
  const proof=await issueAskDJ(askDJOriginal({kind:"history",history_revision:9,needs_confirmation:false,client_message_id:null}));
  fetcher.mockRejectedValueOnce(new Error("provider outcome unknown"));
  const unknown={version:1,state:"unknown",provider_status:null};
  expect(await (await postAskDJ("/dispatch",proof)).json()).toEqual(unknown);
  expect(await (await postAskDJ("/status",proof)).json()).toEqual(unknown);
  expect((await postAskDJ("/dispatch",proof)).status).toBe(409);
  expect((await postAskDJ("/challenge",proof.original)).status).toBe(409);
  expect(fetcher).toHaveBeenCalledOnce();
 });

 it("preserves a renewed encrypted APNs recipient after an older request is rejected", async () => {
  await (await pair())();
  const choice=await commitAlertChoice("ask_dj");
  const proof=await issueAskDJ(askDJOriginal({kind:"history",history_revision:9,needs_confirmation:false,client_message_id:null}));
  const old=await env.DB.prepare("SELECT apns_token_nonce FROM registrations WHERE id=?").bind(choice.registration_id).first();
  fetcher.mockImplementationOnce(async()=>{
   await registerConsent(false);
   return Response.json({reason:"Unregistered"},{status:410});
  });
  const outcome={version:1,state:"provider_rejected",provider_status:410};
  expect(await (await postAskDJ("/dispatch",proof)).json()).toEqual(outcome);
  expect(await (await postAskDJ("/status",proof)).json()).toEqual(outcome);
  const current=await env.DB.prepare("SELECT apns_token_nonce,disabled,invalid FROM registrations WHERE id=?")
   .bind(choice.registration_id).first();
  expect(current).toMatchObject({disabled:0,invalid:0});
  expect(current?.apns_token_nonce).not.toBe(old?.apns_token_nonce);
  expect(fetcher).toHaveBeenCalledOnce();
 });

 it("honors the current signed Ask DJ withdrawal in the provider claim after decryption", async () => {
  await (await pair())();
  const choice=await commitAlertChoice("ask_dj");
  const proof=await issueAskDJ(askDJOriginal({kind:"history",history_revision:9,needs_confirmation:false,client_message_id:null}));
  const withdrawing=vi.fn(async()=>commitAlertChoice("ask_dj","withdraw",receiptRef(choice)));
  const db=new Proxy(env.DB,{get(target,key) {
   if (key==="prepare") return (sql:string)=>{
    const statement=target.prepare(sql);
    if (!sql.includes("UPDATE ordinary_ask_dj_deliveries SET state='dispatching'")) return statement;
    return {bind(...values:unknown[]) {
     const bound=statement.bind(...values);
     return {async run(){await withdrawing();return bound.run();}};
    }};
   };
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  const outcome={version:1,state:"withheld",provider_status:null};
  expect(await (await postAskDJ("/dispatch",proof,credential.token,db)).json()).toEqual(outcome);
  expect(await (await postAskDJ("/status",proof)).json()).toEqual(outcome);
  expect(withdrawing).toHaveBeenCalledOnce();
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("recognizes an authenticated unclaimed device without issuing a challenge", async () => {
  const finishPair=await pair("sandbox",false);
  const original=askDJOriginal({kind:"history",history_revision:9,needs_confirmation:false,client_message_id:null});
  expect((await postAskDJ("/challenge",original)).status).toBe(403);
  await finishPair();
  await commitAlertChoice(CATEGORY);
  const unclaimed=await postAskDJ("/challenge",original);
  expect(unclaimed.status).toBe(404);
  expect(await unclaimed.json()).toEqual({error:"ordinary_ask_dj_unclaimed"});
  const unreadable=new Proxy(env.DB,{get(target,key) {
   if (key==="prepare") return (sql:string)=>{
    if (sql.startsWith("SELECT 1 WHERE") && sql.includes("ordinary_alert_consent_receipts")) throw new Error("unavailable");
    return target.prepare(sql);
   };
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  expect((await postAskDJ("/challenge",original,credential.token,unreadable)).status).toBe(503);
  expect((await postAskDJ("/challenge",{...original,profile_binding:"8".repeat(64)})).status).toBe(403);
  expect(await env.DB.prepare("SELECT count(*) n FROM ordinary_ask_dj_deliveries").first()).toEqual({n:0});
  const ask=await commitAlertChoice("ask_dj");
  await commitAlertChoice("ask_dj","withdraw",receiptRef(ask));
  const withheld=await postAskDJ("/challenge",original);
  expect(withheld.status).toBe(403);
  expect(await withheld.json()).toEqual({error:"ordinary_ask_dj_recipient_unavailable"});
  const retired=await post("native/installation/transport/retire",{version:1,operation_id:op,pair_binding:"b".repeat(64)});
  expect(retired.status).toBe(200);
  const rebound={operation:"different-paired-operation",generation:"different-paired-generation",profile:"8".repeat(64),pair:"9".repeat(64)};
  await (await pair("sandbox",false,rebound))();
  const differentPair={...original,transport_operation_id:rebound.operation,
   pairing_generation:rebound.generation,profile_binding:rebound.profile};
  const stillClaimed=await postAskDJ("/challenge",differentPair);
  expect(stillClaimed.status).toBe(403);
  expect(await stillClaimed.json()).toEqual({error:"ordinary_ask_dj_recipient_unavailable"});
 });

 it("excludes a claimed iOS device from unsigned legacy Ask DJ, including OFF and provider rollback", async () => {
  await (await pair("sandbox",false))();
  const sibling="djconnect-ios-SIBLING12345";
  const siblingToken="f".repeat(64);
  const siblingReg=await post("register",{ha_install_id:installation,ha_user_hash:owner,device_id:sibling,
   client_type:"ios",apns_environment:apnsEnvironment,app_bundle_id:appTopic,apns_token:siblingToken,categories:["ask_dj"]});
  expect(siblingReg.status).toBe(200);
  const broad={ha_install_id:installation,ha_user_hash:owner,client_types:["ios"],event_type:"ask_dj_response"};
  const targeted={...broad,target_device_id:device,event_type:"ask_dj_device_confirm",history_revision:21};
  const postLegacy=(body:unknown,flags:Record<string,string>=askDJFlags)=>post("event",body,credential.token,env.DB,flags);
  expect(await (await postLegacy(targeted)).json()).toMatchObject({matched:1,delivered:1});
  fetcher.mockClear();
  const ask=await commitAlertChoice("ask_dj");
  expect(await (await postLegacy(targeted)).json()).toMatchObject({matched:0,delivered:0});
  for (const event_type of ["ask_dj_response","ask_dj_confirm"]) {
   for (const flags of [askDJFlags,{ORDINARY_ASK_DJ_LEGACY_FENCE_ENABLED:"1"}]) {
    expect(await (await postLegacy({...broad,event_type},flags)).json()).toMatchObject({matched:0,delivered:0});
   }
  }
  expect(fetcher).not.toHaveBeenCalled();
  expect(await (await postLegacy({...targeted,target_device_id:sibling})).json()).toMatchObject({matched:1,delivered:1});
  expect(fetcher).toHaveBeenCalledOnce();
  expect(String(fetcher.mock.calls[0]![0])).toBe("https://api.sandbox.push.apple.com/3/device/"+siblingToken);
  fetcher.mockClear();
  await commitAlertChoice("ask_dj","withdraw",receiptRef(ask));
  const reRegister=await post("register",{ha_install_id:installation,ha_user_hash:owner,device_id:device,
   client_type:"ios",apns_environment:apnsEnvironment,app_bundle_id:appTopic,apns_token:alertToken,
   categories:["ask_dj","ask_dj_private_reply_v1"]});
  expect(reRegister.status).toBe(200);
  const personal={...broad,target_device_id:device,event_type:"ask_dj_private_device_response",client_message_id:askDJMessageID,
   private_reply_expires_at:Math.floor(Date.now()/1000)+60};
  expect(await (await postLegacy(personal)).json()).toMatchObject({matched:0,delivered:0});
  const rollback={ORDINARY_ASK_DJ_LEGACY_FENCE_ENABLED:"1"};
  expect((await post(askDJOutboundPath+"/challenge",askDJOriginal({kind:"history",history_revision:9,
   needs_confirmation:false,client_message_id:null}),credential.token,env.DB,rollback)).status).toBe(503);
  expect(await (await postLegacy(targeted,rollback)).json()).toMatchObject({matched:0,delivered:0});
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("rechecks a late signed Ask DJ claim in the legacy provider dispatch predicate", async () => {
  await (await pair("sandbox",false))();
  const claiming=vi.fn(async()=>commitAlertChoice("ask_dj"));
  const db=new Proxy(env.DB,{get(target,key) {
   if (key==="prepare") return (sql:string)=>{
    const statement=target.prepare(sql);
    if (!sql.includes("SELECT 1 FROM registrations") || !sql.includes("AND NOT EXISTS (SELECT 1 FROM ordinary_alert_consent_receipts")) return statement;
    return {bind(...values:unknown[]) {
     const bound=statement.bind(...values);
     return {async first(){await claiming();return bound.first();}};
    }};
   };
   const value=Reflect.get(target,key,target);
   return typeof value==="function" ? value.bind(target) : value;
  }});
  const event={ha_install_id:installation,ha_user_hash:owner,client_types:["ios"],target_device_id:device,
   event_type:"ask_dj_device_response",history_revision:21};
  const result=await post("event",event,credential.token,db,askDJFlags);
  expect(result.status).toBe(200);
  expect(await result.json()).toMatchObject({matched:0,delivered:0,failed:0});
  expect(claiming).toHaveBeenCalledOnce();
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("refreshes only an untouched exact Ask DJ challenge and rejects its old signed challenge", async () => {
  await (await pair())();
  await commitAlertChoice("ask_dj");
  const original=askDJOriginal({kind:"history",history_revision:7,needs_confirmation:false,client_message_id:null});
  const early=await issueAskDJ(original);
  await env.DB.prepare("UPDATE ordinary_ask_dj_deliveries SET challenge_deadline_ms=1").run();
  const fresh=await issueAskDJ(original);
  expect(fresh.challenge.nonce).not.toBe(early.challenge.nonce);
  expect((await postAskDJ("/dispatch",early)).status).toBe(409);
  expect((await postAskDJ("/dispatch",fresh)).status).toBe(200);
  expect(fetcher).toHaveBeenCalledOnce();
 });
});

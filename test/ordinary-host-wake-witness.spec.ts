import {currentDistribution,selectWakeDistribution} from "../src/host-wake-receiving/ordinary-cover-distribution";
import activitySchema from "../migrations/0028_ordinary_activity_targets.sql?raw";
import predecessorSchema from "../migrations/0050_ordinary_activity_predecessor_retirements.sql?raw";
import projectSchema from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import {createProtectedProjectReleaseIntake} from "../src/native-push/project-release-catalog";
import cbor from "cbor";
import * as pki from "pkijs";
import {createExecutionContext,env} from "cloudflare:test";
import {afterEach,beforeAll,beforeEach,describe,expect,it,vi} from "vitest";
import worker from "../src/index";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import pairSchema from "../migrations/0027_native_paired_transport.sql?raw";
import hostWakeSchema from "../migrations/0029_ordinary_host_wake.sql?raw";
import statusSchema from "../migrations/0049_ordinary_host_wake_apple_status.sql?raw";
import * as appleEvidence from "../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import originSchema from "../migrations/0034_ordinary_host_wake_origin.sql?raw";
import {createOrdinaryOriginHttp,ordinaryOriginPrefix} from "../src/host-wake-receiving/ordinary-origin";
import {ordinaryOriginSigningBytes,type OrdinaryOriginChallenge,type OrdinaryOriginOriginal} from "../src/host-wake-receiving/ordinary-origin-wire";
import distributionSchema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import {ordinaryOutboundWakeSigningBytes} from "../src/host-wake-receiving/ordinary-wake";
import {SERVER_PREFIX} from "../coordinator/host-app-wake-receiving/server-wire";
import {ordinaryTargetAAD,ordinaryTargetPrefix,ordinaryTargetSigningBytes} from "../src/host-wake-receiving/ordinary-target";
import {unseal} from "../src/surface-push/crypto";
import {NATIVE_VERSION} from "../coordinator/host-app-wake-receiving/wire";
import {VERSION as WAKE_VERSION} from "../coordinator/host-app-wake/wire";
import {createOrdinaryNativeRoleHttp,ordinaryNativeRolePrefix,ordinaryNativeRoleSigningBytes} from "../src/host-wake-receiving/ordinary-native-role";
import {createOrdinaryHostWakeIssuer,ordinaryHostWakeOfferPath,ordinaryHostWakeReadinessPath} from "../src/host-wake-receiving/ordinary-issuer";
import {base64Encode,base64Url,sha256Hex} from "../src/crypto";
import {issueInstallToken} from "../src/repositories/installTokens";
import {canonical} from "../src/surface-push/wire";
import {createOrdinaryHostWakeWitnessHttp,ordinaryHostWakeFirstRolePossessionBytes,ordinaryHostWakeSigningBytes,ordinaryHostWakeWitnessPrefix,resolveOrdinaryHostWakeWitness}
 from "../src/host-wake-receiving/ordinary-paired-witness";

afterEach(()=>vi.restoreAllMocks());

const signatureAlgorithm = {name:"ECDSA",hash:"SHA-256"};
const keyAlgorithm = {name:"ECDSA",namedCurve:"P-256"};
async function signingKeyPair():Promise<CryptoKeyPair> {
 const key = await crypto.subtle.generateKey(keyAlgorithm,true,["sign","verify"]);
 if (!("privateKey" in key && "publicKey" in key)) throw new Error("Expected an asymmetric test key");
 return key;
}
async function binaryKey(format:"raw"|"spki"|"pkcs8",key:CryptoKey):Promise<ArrayBuffer> {
 const encoded = await crypto.subtle.exportKey(format,key);
 if (!(encoded instanceof ArrayBuffer)) throw new Error("Expected a binary test key");
 return encoded;
}
const hexDigest = async (value:Uint8Array<ArrayBuffer>|ArrayBuffer) =>
 Array.from(await digest(value),byte=>byte.toString(16).padStart(2,"0")).join("");
const app = "ZEML4LPXH4.dev.djconnect.ios";
const transport = "paired-transport-original";
const generation = "consent-generation";
const installation = "fixture-ha";
let credential: Awaited<ReturnType<typeof issueInstallToken>>;
let core: CryptoKeyPair;
let roleCore: CryptoKeyPair;
let roleThumbprint: string;
let apple: CryptoKeyPair;
const digest = async (value: Uint8Array<ArrayBuffer> | ArrayBuffer) => new Uint8Array(await crypto.subtle.digest("SHA-256",value));
const spki = async (key: CryptoKey) => base64Encode(await binaryKey("spki",key));
const keyId = async (key: CryptoKey) => base64Encode(await digest(await binaryKey("raw",key)));

function post(action: string, value: unknown, token = credential.token, db = env.DB) {
 const handler = createOrdinaryHostWakeWitnessHttp(db,() => true);
 return handler(new Request("https://api.djconnect.dev" + ordinaryHostWakeWitnessPrefix + action, {
  method:"POST", headers:{authorization:"Bearer " + token,"content-type":"application/json"}, body:canonical(value),
 })).then(response => response!);
}

const original = (operation: string): Parameters<typeof ordinaryNativeRoleSigningBytes>[1] => {
 const at = Date.now();
 return {version:1,transport_operation_id:transport,operation_id:operation,platform:"ipados",apns_environment:"sandbox",
  consent_generation:generation,role_core_key_thumbprint:roleThumbprint,session_binding_sha256:"a".repeat(64),original_authorize_request_sha256:"b".repeat(64),
  issued_at_ms:at,expires_at_ms:at+10_000};
};

async function pair(environment = "sandbox", hasReceipt = true) {
 const until = Date.now()+60_000;
 const fingerprint = await hexDigest(await binaryKey("spki",core.publicKey));
 const native = {client_type:"ios",apns_environment:environment,core_key_thumbprint:fingerprint,pairing_generation:"pair-generation"};
 const receipt = {version:1,state:"registered",audience:"djconnect-installation-paired-transport",operation_id:transport,
  ha_install_id:installation, install_credential_id:credential.id,evidence_expires_at_ms:until,...native};
 // The fixture starts directly after genuine neutral enrollment. The ordinary
 // challenge below still requires both actual P256 signatures and counter CAS.
 await env.DB.prepare(`INSERT INTO native_paired_transport_originals(credential_id,credential_hash,ha_install_id,operation_id,
  pairing_generation,pair_binding,original_json,challenge_json,challenge_expires_at_ms,core_public_spki,evidence_expires_at_ms,
  apple_key_sha256,receipt_json,distribution_receipt_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(credential.id,credential.tokenHash,installation,transport,
  native.pairing_generation,"c".repeat(64),canonical(native),"{}",until,await spki(core.publicKey),until,
  await sha256Hex(await keyId(apple.publicKey)),hasReceipt ? canonical(receipt) : null,
   hasReceipt ? "a".repeat(64) : null).run();
}

async function appAttestAssertion(key:CryptoKeyPair,transcript:Uint8Array<ArrayBuffer>,counter:number,build:string,category=3) {
 const props = cbor.encode(new Map<string,unknown>([["apple_bundle_version_01",build],
  ["apple_validation_category_01",Buffer.from([category,0,0,0])]]));
 const auth = new Uint8Array(37+props.length);
 auth.set(await digest(Uint8Array.from(new TextEncoder().encode(app))));
 auth[32]=0xc0;
 new DataView(auth.buffer).setUint32(33,counter,false);
 auth.set(props,37);
 const combined = new Uint8Array(auth.length+32);
 combined.set(auth);
 combined.set(await digest(transcript),auth.length);
 const signature = await crypto.subtle.sign(signatureAlgorithm,key.privateKey,await digest(combined));
 const assertion = cbor.encode(new Map([["signature",Buffer.from(pki.createCMSECDSASignature(signature))],
  ["authenticatorData",Buffer.from(auth)]]));
 return base64Encode(assertion);
}

async function makeProof(source = original("ordinary-original"), options: {
 counter?: number; build?: string; claimedBuild?: string; category?: number; appleKey?: CryptoKeyPair; keyId?: string; wrongSession?: boolean;
} = {}) {
 const response = await post("challenge",source);
 expect(response.status).toBe(200);
 const challenge = await response.json();
 if (!challenge || typeof challenge!=="object" || !("first_role" in challenge) || typeof challenge.first_role!=="boolean")
  throw new Error("Missing role selection");
 const coreTranscript = ordinaryHostWakeSigningBytes(challenge,source);
 const appleTranscript = ordinaryHostWakeSigningBytes(challenge,options.wrongSession ? {...source,session_binding_sha256:"d".repeat(64)} : source);
 const selected = options.appleKey ?? apple;
 const assertion = await appAttestAssertion(selected,appleTranscript,options.counter??1,options.build??"90101",options.category??3);
 return {version:1,transport_operation_id:transport,operation_id:source.operation_id,
  role_core_public_key_spki_b64:await spki(roleCore.publicKey),
  core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,coreTranscript)),
  ...(challenge.first_role ? {neutral_core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,core.privateKey,
   ordinaryHostWakeFirstRolePossessionBytes(challenge,source)))} : {}),
  apple_proof:{key_id_b64:options.keyId??await keyId(selected.publicKey),public_key_spki_b64:await spki(selected.publicKey),
   assertion_b64:assertion,bundle_version:options.claimedBuild??options.build??"90101"}};
}

describe("Ordinary Host Wake dual-signed currentness witness, no enrollment or provider effect", () => {
 beforeAll(async () => {
  for (const sql of [installSchema,pairSchema,distributionSchema,hostWakeSchema,statusSchema,originSchema,activitySchema,predecessorSchema,projectSchema])
   for (const statement of sql.replace(/^--.*$/gm,"").split(";").map(part => part.trim()).filter(Boolean))
    await env.DB.prepare(statement).run();
 });
 beforeEach(async () => {
  for (const table of ["ordinary_activity_targets","ordinary_activity_roles","apple_project_push_releases","ordinary_host_wake_attempts","ordinary_host_wake_targets","ordinary_host_wake_origin_challenges","ordinary_host_wake_origin_counters","ordinary_host_wake_role_jobs","ordinary_host_wake_enrollment_offers","ordinary_host_wake_distributions","host_wake_ordinary_withdrawals","host_wake_ordinary_counters","host_wake_ordinary_witnesses",
   "native_paired_transport_originals","install_tokens"]) await env.DB.prepare(`DELETE FROM ${table}`).run();
  credential = await issueInstallToken(env.DB,{ha_install_id:installation});
  core = await signingKeyPair();
  roleCore = await signingKeyPair();
  roleThumbprint = await hexDigest(await binaryKey("spki",roleCore.publicKey));
  apple = await signingKeyPair();
 });

 it("accepts one exact original with a future signed build, but creates no ready or push role",async () => {
  await pair();
  const proof = await makeProof();
  const responses = await Promise.all([post("confirm",proof),post("confirm",proof)]);
  expect(responses.map(response => response.status).sort()).toEqual([200,503]);
  const winner = responses.find(response => response.status === 200)!;
  expect(await winner.json()).toMatchObject({version:1,state:"verified",operation_id:proof.operation_id});
  expect(await env.DB.prepare("SELECT state,assertion_counter FROM host_wake_ordinary_witnesses").first())
   .toEqual({state:"verified",assertion_counter:1});
  const endpoint = createOrdinaryHostWakeWitnessHttp(env.DB,() => true);
  expect(await endpoint(new Request("https://api.djconnect.dev/v1/push/host-app-wake/enrollment/readiness"))).toBeUndefined();
 });

 it("verifies exactly one paired origin using both enrolled keys and current consent",async () => {
  await pair();
  const witness = original("origin-original");
  expect((await post("confirm",await makeProof(witness))).status).toBe(200);
  const release = {schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
   signed_bundle_build:"90101",signed_team_id:"ZEML4LPXH4",candidate_sha:"d".repeat(40),signed_artifact_sha256:"e".repeat(64),
   distribution:"development",aps_environment_entitlement:"development",app_attest_environment_entitlement:"development",device_families:[1,2]};
  const signedRelease = canonical(release);
  const releaseDigest = await sha256Hex(signedRelease);
  await env.DB.prepare("INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
   .bind("1001","1",release.candidate_sha,release.signed_bundle_id,release.signed_bundle_build,release.signed_team_id,
    "development","sandbox",release.signed_artifact_sha256,releaseDigest,signedRelease,1,1).run();

  const roleID = "verified-role";
  const request: OrdinaryOriginOriginal = {
   version:1,ha_install_id:installation,transport_operation_id:transport,pairing_generation:"pair-generation",
   role_operation_id:roleID,selected_ha_origin_sha256:"e".repeat(64),session_binding_sha256:witness.session_binding_sha256,
   consent_generation:witness.consent_generation,original_authorize_request_sha256:witness.original_authorize_request_sha256,
   issued_at_ms:Date.now(),expires_at_ms:witness.expires_at_ms,
  };
  const originHandler = createOrdinaryOriginHttp(env.DB,() => true);
  const send = async (action: string, value: Record<string,unknown>, token = credential.token) => (await originHandler(
   new Request("https://api.djconnect.dev" + ordinaryOriginPrefix + action, {
    method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},
    body:canonical({version:1,original:request,current_witness:witness,...value}),
   })))!;
  expect((await send("challenge",{})).status).toBe(503);

  const native = await signingKeyPair();
  await env.DB.prepare(`INSERT INTO ordinary_host_wake_role_jobs
   (credential_id,credential_hash,ha_install_id,offer_id,role_operation_id,transport_operation_id,pairing_generation,
    native_key_sha256,consent_json,challenge_json,distribution_receipt_sha256,expires_at_ms,state,
    native_public_key_spki_b64,native_evidence_expires_at_ms,role_core_public_key_spki_b64)
   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'verified',?,?,?)`)
   .bind(credential.id,credential.tokenHash,installation,"origin-offer",roleID,transport,request.pairing_generation,
    await sha256Hex(await keyId(native.publicKey)),canonical(witness),"{}",releaseDigest,witness.expires_at_ms,
    await spki(native.publicKey),witness.expires_at_ms+5000,await spki(roleCore.publicKey)).run();

  expect((await send("challenge",{original:{...request,session_binding_sha256:"c".repeat(64)}})).status).toBe(503);
  const wrongCredential = await issueInstallToken(env.DB,{ha_install_id:"different-installation"});
  expect((await send("challenge",{},wrongCredential.token)).status).toBe(503);
  const issue = async () => {
   const reply = await send("challenge",{});
   expect(reply.status).toBe(200);
   return await reply.json<OrdinaryOriginChallenge>();
  };
  const makeOriginProof = async (challenge: OrdinaryOriginChallenge, counter: number, appleKey = apple, coreKey = roleCore) => {
   const transcript = ordinaryOriginSigningBytes(challenge,request);
   return {challenge,core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,coreKey.privateKey,transcript)),
    apple_proof:{key_id_b64:await keyId(appleKey.publicKey),public_key_spki_b64:await spki(appleKey.publicKey),
     assertion_b64:await appAttestAssertion(appleKey,transcript,counter,"90101")}};
  };
  const challenge = await issue();
  expect((await send("confirm",await makeOriginProof(challenge,2,apple,core))).status).toBe(403);
  expect((await send("confirm",await makeOriginProof(challenge,2,native))).status).toBe(403);
  const proof = await makeOriginProof(challenge,2);
  expect((await send("confirm",{...proof,original:{...request,selected_ha_origin_sha256:"c".repeat(64)}})).status).toBe(503);
  const concurrent = await Promise.all([send("confirm",proof),send("confirm",proof)]);
  expect(concurrent.filter(response => response.status === 200)).toHaveLength(1);
  expect(concurrent.filter(response => !response.ok)).toHaveLength(1);
  expect(await concurrent.find(response => response.status === 200)!.json()).toEqual({
   version:1,state:"verified",challenge_id:challenge.challenge_id,selected_ha_origin_sha256:request.selected_ha_origin_sha256,
   expires_at_ms:request.expires_at_ms,
  });
  const next = await issue();
  expect((await send("confirm",await makeOriginProof(next,2))).status).toBe(403);
  await env.DB.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  expect((await send("confirm",await makeOriginProof(next,3))).status).not.toBe(200);
  expect(await env.DB.prepare("SELECT count(*) AS verified FROM ordinary_host_wake_origin_challenges WHERE proof_counter IS NOT NULL").first())
   .toEqual({verified:1});
  expect(await env.DB.prepare("SELECT count(*) AS targets FROM ordinary_host_wake_targets").first()).toEqual({targets:0});
 });

 it("resolves only the latest signed original for an internal issuer and no ready response",async () => {
  await pair();
  const first = original("read-first");
  expect((await post("confirm",await makeProof(first))).status).toBe(200);
  const authored = new Request("https://api.djconnect.dev/v1/push/host-app-wake/enrollment/readiness", {
   headers:{authorization:"Bearer " + credential.token},
  });
  const resolve = (requested = first, request = authored) => resolveOrdinaryHostWakeWitness(env.DB,request,requested,() => true);
  await expect(resolve()).resolves.toMatchObject({original:first, assertionCounter:1, assertedBundleVersion:"90101"});
  await expect(resolve({...first,session_binding_sha256:"d".repeat(64)})).rejects.toThrow();
  const second = original("read-second");
  expect((await post("confirm",await makeProof(second,{counter:2}))).status).toBe(200);
  await expect(resolve()).rejects.toThrow();
  await expect(resolve(second)).resolves.toMatchObject({original:second, assertionCounter:2});
  await env.DB.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
  await expect(resolve(second)).rejects.toThrow();
 });

 it.each(["invalid-attestation","outside-lead","lead","elapsed","old-record","hard-expiry","unavailable",
  "stale-status","role-changed","pair-retired","throttled","bad-assertion"])(
  "requires the exact issued offer and verifies only public certificate status on role resume (%s)",async mode => {
  await pair();
  const source = original("ordinary-readiness");
  expect((await post("confirm",await makeProof(source))).status).toBe(200);
  const providerKey = await signingKeyPair();
  const pem = base64Encode(await binaryKey("pkcs8",providerKey.privateKey));
  const scope = {sandbox:{environment:"sandbox" as const,topic:"dev.djconnect.ios",APNS_KEY_ID:"ABCDEFGHIJ",APNS_TEAM_ID:"ZEML4LPXH4",
   APNS_PRIVATE_KEY:`-----BEGIN PRIVATE KEY-----\n${pem}\n-----END PRIVATE KEY-----`}};
  const issuer = createOrdinaryHostWakeIssuer(env.DB,scope,() => true);
  const auth = {authorization:"Bearer " + credential.token};
  const get = (credentials = auth) => new Request("https://api.djconnect.dev" + ordinaryHostWakeReadinessPath +
   "?platform=ipados&apns_environment=sandbox", {headers:credentials});
  const offer = (value = source) => new Request("https://api.djconnect.dev" + ordinaryHostWakeOfferPath, {
   method:"POST", headers:{...auth,"content-type":"application/json"}, body:canonical(value),
  });
  expect((await issuer(get()))?.status).toBe(503);
  expect((await issuer(offer()))?.status).toBe(503);
  const evidence = {schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
   signed_bundle_build:"90101",signed_team_id:"ZEML4LPXH4",candidate_sha:"d".repeat(40),signed_artifact_sha256:"e".repeat(64),
   distribution:"development",aps_environment_entitlement:"development",app_attest_environment_entitlement:"development",device_families:[1,2]};
  const body = canonical(evidence);
  await env.DB.prepare(`INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)`)
   .bind("1001","1",evidence.candidate_sha,evidence.signed_bundle_id,evidence.signed_bundle_build,evidence.signed_team_id,
    evidence.distribution,"sandbox",evidence.signed_artifact_sha256,await sha256Hex(body),body,1,1).run();
  expect((await issuer(get()))?.status).toBe(503);
  expect((await issuer(offer({...source,session_binding_sha256:"f".repeat(64)})))?.status).toBe(503);
  expect((await issuer(offer()))?.status).toBe(200);
  const issued = (await issuer(get()))!;
  expect(issued.status).toBe(200);
  expect(issued.headers.get("cache-control")).toBe("no-store");
  expect(await issued.json()).toEqual({contract_version:1,ready:true,installation_id:installation,platform:"ipados",apns_environment:"sandbox"});
  const issuedOffer = (await issuer(offer()))!;
  const {offer_id} = await issuedOffer.json<{offer_id:string}>();
  const network = {calls:0};
  const nativeRole = createOrdinaryNativeRoleHttp(env.DB,() => true,Date.now,async () => {
   network.calls++;
   throw new Error("malformed proof must never reach Apple network");
  });
  const native = (action: string, value: unknown, authorization = auth.authorization) => nativeRole(
   new Request("https://api.djconnect.dev" + ordinaryNativeRolePrefix + action, {
    method:"POST", headers:{authorization,"content-type":"application/json"}, body:canonical(value),
   }));
  const nativeKey = await signingKeyPair();
  if (!("publicKey" in nativeKey)) throw new Error("expected native P256 fixture pair");
  const command = {version:1,offer_id,role_operation_id:"native-role-op",current_witness:source,
   native_key_id_b64:await keyId(nativeKey.publicKey),host_installation_id:"native-ios-install-fixture"};
  expect((await native("challenge",{...command,native_key_id_b64:await keyId(apple.publicKey)}))?.status).toBe(503);
  const nativeChallenge = (await native("challenge",command))!;
  expect(nativeChallenge.status).toBe(200);
  const roleChallenge = await nativeChallenge.json();
  const transcript = ordinaryNativeRoleSigningBytes(roleChallenge,source);
  const actualNeutralProof = await appAttestAssertion(apple,transcript,2,"90101");
  const proof = {version:1,offer_id,role_operation_id:command.role_operation_id,current_witness:source,
   core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,transcript)),
   neutral_apple_proof:{key_id_b64:await keyId(apple.publicKey),public_key_spki_b64:await spki(apple.publicKey),assertion_b64:actualNeutralProof},
   native_attestation_b64:"AA=="};
  const other = await issueInstallToken(env.DB,{ha_install_id:installation});
  expect((await native("complete",proof,"Bearer " + other.token))?.status).toBe(503);
  if(mode!=="invalid-attestation") {
   // The certificate verifier has its own signed DER fixtures. Isolate its
   // output here while exercising real D1, both assertions and Core signatures.
   const now=Date.now(), hard=now+1_800_000, statusEnd=now+(mode==="outside-lead"?600_000:90_000);
   const certificates={issuer_b64:btoa("common issuer"),signer_b64:btoa("common signer")};
   const privateReceipt=Uint8Array.from([1,2,3,4,5,6]);
   const first=vi.spyOn(appleEvidence,"verifyAppleAttestationEvidence").mockResolvedValueOnce({
    scope:"APPLE_ATTESTATION_AND_RECEIPT_CRYPTO_STATUS_ONLY_NO_ENROLLMENT",
    receiptScope:"APPLE_RECEIPT_SIGNATURE_PATH_FIELDS_AND_FRESH_SIGNED_COMMON_STATUS_ONLY_NO_ENROLLMENT",
    attestationPathScope:"APPLE_APPATTEST_PROTOCOL_PATH_VALIDITY_ONLY_NO_REVOCATION_ASSERTION",
    receipt:privateReceipt,receiptCreated:now,receiptCertificates:certificates,expires:hard,
    statusCheckedAt:now,statusExpiresAt:statusEnd,public_key_spki_b64:await spki(nativeKey.publicKey),
    launch_validation_category_b64:"AwAAAA==",bundle_version:"90101"});
   expect((await native("complete",proof))?.status).toBe(200);
   const readRole=()=>env.DB.prepare("SELECT * FROM ordinary_host_wake_role_jobs WHERE state='verified'").first();
   const saved=await readRole();
   expect(saved).toMatchObject({receipt_issuer_b64:certificates.issuer_b64,receipt_signer_b64:certificates.signer_b64,
    apple_evidence_expires_at_ms:hard,native_evidence_expires_at_ms:statusEnd,status_retry_after_ms:0});
   expect(JSON.stringify(saved)).not.toContain(base64Encode(privateReceipt));
   const update=(set:string)=>env.DB.prepare("UPDATE ordinary_host_wake_role_jobs SET "+set+" WHERE state='verified'").run();
   const oldEnd=mode==="outside-lead"||mode==="lead"?statusEnd:1;
   if(oldEnd===1) await update("native_evidence_expires_at_ms=1");
   if(mode==="hard-expiry") await update("apple_evidence_expires_at_ms=1");
   if(mode==="old-record") await update("apple_evidence_expires_at_ms=NULL,receipt_issuer_b64=NULL,receipt_signer_b64=NULL");
   if(mode==="throttled") await update("status_retry_after_ms="+hard);
   const status=vi.spyOn(appleEvidence,"refreshAppleReceiptCertificateStatus").mockImplementation(async certs=>{
    expect(certs).toEqual(certificates);
    if(mode==="unavailable") throw new appleEvidence.NativeReceiptStatusUnavailable();
    if(mode==="pair-retired") await env.DB.prepare("UPDATE native_paired_transport_originals SET retired=1").run();
    if(mode==="role-changed") await update("receipt_signer_b64='Qw=='");
    const checkedAt=Date.now();
    return {checkedAt,expiresAt:mode==="stale-status"?checkedAt:hard+60_000};
   });
   const next={...original("next-session"),session_binding_sha256:"6".repeat(64)};
   expect((await post("confirm",await makeProof(next,{counter:3}))).status).toBe(200);
   const nextOffer=(await issuer(offer(next)))!;
   expect(nextOffer.status).toBe(200);
   const nextID=(await nextOffer.json<{offer_id:string}>()).offer_id;
   const resume=await native("challenge",{version:1,offer_id:nextID,current_witness:next,resume:true,
    selected_ha_origin_sha256:"7".repeat(64),host_installation_id:command.host_installation_id,
    native_key_id_b64:command.native_key_id_b64});
   expect(status).not.toHaveBeenCalled();
   if(mode==="old-record"||mode==="hard-expiry") {
    expect(resume?.status).toBe(503);
    return;
   }
   expect(resume?.status).toBe(200);
   const bytes=ordinaryNativeRoleSigningBytes(await resume!.json(),next);
   const complete={version:1,offer_id:nextID,role_operation_id:command.role_operation_id,current_witness:next,
    core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,bytes)),
    neutral_apple_proof:{...proof.neutral_apple_proof,assertion_b64:await appAttestAssertion(apple,bytes,4,"90101")},
    native_assertion_b64:await appAttestAssertion(mode==="bad-assertion"?apple:nativeKey,bytes,1,"90101")};
   const reply=await native("complete",complete);
   const success=mode==="lead"||mode==="elapsed"||mode==="outside-lead";
   expect(reply?.status).toBe(success?200:503);
   expect(status).toHaveBeenCalledTimes(["outside-lead","throttled","bad-assertion"].includes(mode)?0:1);
   expect(first).toHaveBeenCalledTimes(1);
   expect(network.calls).toBe(0);
   const effective=success&&mode!=="outside-lead"?hard:oldEnd;
   expect(await readRole()).toMatchObject({role_operation_id:command.role_operation_id,
    offer_id:success?nextID:offer_id,apple_evidence_expires_at_ms:hard,native_evidence_expires_at_ms:effective,
    native_assertion_counter:success?1:0});
   expect(await env.DB.prepare("SELECT counter FROM host_wake_ordinary_counters").first()).toEqual({counter:success?4:3});
   expect((await native("complete",complete))?.status).toBe(503);
   expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM ordinary_host_wake_targets").first()).toEqual({n:0});
   return;
  }
  expect((await native("complete",proof))?.status).toBe(503);
  expect(network.calls).toBe(0);
  expect(await env.DB.prepare("SELECT state,role_receipt_json FROM ordinary_host_wake_role_jobs").first())
   .toEqual({state:"unknown",role_receipt_json:null});
  expect(await env.DB.prepare("SELECT counter FROM host_wake_ordinary_counters").first()).toEqual({counter:1});
  expect((await issuer(get({authorization:"Bearer " + other.token})))?.status).toBe(503);
  const withdrawn = await post("withdraw",{version:1,transport_operation_id:transport,consent_generation:generation});
  expect(withdrawn.status).toBe(200);
  expect((await issuer(get()))?.status).toBe(503);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM ordinary_host_wake_enrollment_offers").first()).toEqual({n:1});
 });

 it.each([[false,false,"ipados",false],[true,false,"ipados",false],[true,true,"ipados",false],
  [true,true,"ios",false],[true,true,"ipados",true],[true,true,"ios",true]] as const)(
  "registers a single encrypted token: retained %s, project %s on %s, same purpose %s",async (retainSession,project,platform,samePurpose) => {
  await pair();
  const enrolling = {...original("role-original"),platform};
  expect((await post("confirm",await makeProof(enrolling))).status).toBe(200);
  const release = {schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
   signed_bundle_build:"90101",signed_team_id:"ZEML4LPXH4",candidate_sha:"d".repeat(40),signed_artifact_sha256:"e".repeat(64),
   distribution:"development",aps_environment_entitlement:"development",app_attest_environment_entitlement:"development",device_families:[1,2]};
  const signedRelease = canonical(release);
  const distributionDigest = await sha256Hex(signedRelease);
  const pin="b".repeat(64);
  if(project) {
   const profile="ios_internal";
   const descriptor={
    schema_version:1,kind:"apple_project_push_release_v1",profile,platform,bundle_id:release.signed_bundle_id,
    team_id:release.signed_team_id,build:release.signed_bundle_build,source_sha:release.candidate_sha,
    signed_artifact_sha256:release.signed_artifact_sha256,signed_executable_sha256:"6".repeat(64),
    artifact_format:"djconnect-signed-app-tree-v1",distribution:"development",apns_environment:"sandbox",
    app_attest_environment:"development",app_attest_signing_shape:"development",roles:["ask_dj","live_activity","moments"],
    activitykit_playback_update_scope:"private_existing_activity_playback_v1",expires_at_ms:Date.now()+240000};
   const raw=canonical(descriptor);
   const publisher={repositoryId:1264041589,workflowPath:".github/workflows/fixture",environment:"fixture",profile} as const;
   const write=createProtectedProjectReleaseIntake(env.DB,publisher,async()=>({...publisher,kind:"verified_apple_project_release_provenance_v1",
    descriptorDigest:await sha256Hex(raw),sourceSha:descriptor.source_sha,signedArtifactSha256:descriptor.signed_artifact_sha256,
    signedExecutableSha256:descriptor.signed_executable_sha256,extensionExecutableSha256:null,workflowArtifactDigest:"c".repeat(64),
    runId:"764",runAttempt:"1",artifactId:"921"}),pin);
   const {descriptorDigest}=await write(raw,Uint8Array.of(71),new AbortController().signal);
   // The neutral installation may predate the current app update.
   let pairDigest=descriptorDigest;
   if(platform==="ios") {
    const earlier={...descriptor,build:"89101",source_sha:"a".repeat(40),signed_artifact_sha256:"7".repeat(64)};
    const earlierRaw=canonical(earlier);
    const previous=createProtectedProjectReleaseIntake(env.DB,publisher,async()=>({...publisher,kind:"verified_apple_project_release_provenance_v1",
     descriptorDigest:await sha256Hex(earlierRaw),sourceSha:earlier.source_sha,signedArtifactSha256:earlier.signed_artifact_sha256,
     signedExecutableSha256:earlier.signed_executable_sha256,extensionExecutableSha256:null,workflowArtifactDigest:"c".repeat(64),
     runId:"763",runAttempt:"1",artifactId:"919"}),pin);
    pairDigest=(await previous(earlierRaw,Uint8Array.of(71),new AbortController().signal)).descriptorDigest;
   }
   await env.DB.prepare("UPDATE native_paired_transport_originals SET distribution_receipt_sha256=? WHERE credential_id=?")
    .bind(pairDigest,credential.id).run();
   await env.DB.prepare("INSERT INTO ordinary_activity_roles VALUES(?,?,?,?,?,?,?)")
    .bind(credential.id,transport,await spki(roleCore.publicKey),roleThumbprint,await sha256Hex(await keyId(apple.publicKey)),1,"fixture-role").run();
   const target={...enrolling,update_scope:descriptor.activitykit_playback_update_scope};
   await env.DB.prepare("INSERT INTO ordinary_activity_targets VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .bind(credential.id,transport,"activity",crypto.randomUUID(),enrolling.consent_generation,enrolling.session_binding_sha256,
     "{}",canonical(target),"fixture",descriptorDigest,Date.now()+120000,"sealed","nonce").run();
  } else await env.DB.prepare("INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
   .bind("1001","1",release.candidate_sha,release.signed_bundle_id,release.signed_bundle_build,release.signed_team_id,
    "development","sandbox",release.signed_artifact_sha256,distributionDigest,signedRelease,1,1).run();
  const sdk = await signingKeyPair();
  const sdkID = await keyId(sdk.publicKey);
  if(project) {
   // Qualify the initial offer and role challenge before exercising retained role reuse below.
   const pk = await signingKeyPair();
   const key = base64Encode(await binaryKey("pkcs8",pk.privateKey));
   const issuer = createOrdinaryHostWakeIssuer(env.DB,{sandbox:{environment:"sandbox",topic:"dev.djconnect.ios",
    APNS_KEY_ID:"ABCDEFGHIJ",APNS_TEAM_ID:"ZEML4LPXH4",APNS_PRIVATE_KEY:`-----BEGIN PRIVATE KEY-----\n${key}\n-----END PRIVATE KEY-----`}},() => true,Date.now,pin);
   const auth = {authorization:"Bearer " + credential.token,"content-type":"application/json"};
   const offer = () => issuer(new Request("https://api.djconnect.dev" + ordinaryHostWakeOfferPath,
    {method:"POST",headers:auth,body:canonical(enrolling)}));
   await env.DB.prepare("UPDATE ordinary_activity_targets SET token_nonce=''").run();
   expect((await offer())?.status).toBe(503);
   await env.DB.prepare("UPDATE ordinary_activity_targets SET token_nonce='nonce'").run();
   const accepted=(await offer())!;
   expect(accepted.status).toBe(200);
   const {offer_id}=await accepted.json<{offer_id:string}>();
   const nativeRole = createOrdinaryNativeRoleHttp(env.DB,() => true,Date.now,async()=>{throw new Error("no network");},pin);
   const role = await nativeRole(new Request("https://api.djconnect.dev" + ordinaryNativeRolePrefix + "challenge",
    {method:"POST",headers:auth,body:canonical({version:1,offer_id,role_operation_id:"initial-role-op",current_witness:enrolling,
     native_key_id_b64:sdkID,host_installation_id:"native-ios-install-fixture"})}));
   expect(role?.status).toBe(200);
   await env.DB.prepare("DELETE FROM ordinary_host_wake_role_jobs WHERE role_operation_id='initial-role-op'").run();
  }
  const roleID = crypto.randomUUID();
  const originalRole = {offer_id:crypto.randomUUID(),native_key_id_b64:sdkID,host_installation_id:crypto.randomUUID(),platform,
   apns_environment:"sandbox",host_bundle_id:"dev.djconnect.ios",signed_bundle_build:"89101",
   signed_environment_receipt_sha256:"c".repeat(64)};
  const roleReceipt = {version:1,state:"verified",offer_id:originalRole.offer_id,role_operation_id:roleID,
   apns_environment:originalRole.apns_environment,platform:originalRole.platform,host_installation_id:originalRole.host_installation_id,
   native_key_id_b64:sdkID,signed_environment_receipt_sha256:originalRole.signed_environment_receipt_sha256,
   session_binding_sha256:enrolling.session_binding_sha256,consent_generation:enrolling.consent_generation,
   original_authorize_request_sha256:enrolling.original_authorize_request_sha256,
   role_core_key_thumbprint:enrolling.role_core_key_thumbprint,expires_at_ms:enrolling.expires_at_ms};
  const before = Date.now();
  // Start after a previously verified native role from an older real signing
  // family on this isolated fixture. The new assertion and wire remain genuine.
  await env.DB.prepare(`INSERT INTO ordinary_host_wake_role_jobs
   (credential_id,credential_hash,ha_install_id,offer_id,role_operation_id,transport_operation_id,pairing_generation,native_key_sha256,
    consent_json,challenge_json,distribution_receipt_sha256,expires_at_ms,state,native_public_key_spki_b64,
    native_evidence_expires_at_ms,role_core_public_key_spki_b64,role_receipt_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'verified',?,?,?,?)`)
   .bind(credential.id,credential.tokenHash,installation,originalRole.offer_id,roleID,transport,"pair-generation",await sha256Hex(sdkID),
    canonical(enrolling),canonical(originalRole),originalRole.signed_environment_receipt_sha256,before-10_000,
    await spki(sdk.publicKey),before+60_000,await spki(roleCore.publicKey),canonical(roleReceipt)).run();
  // Role verification spends the next neutral counter before the target flow.
  await env.DB.prepare("UPDATE host_wake_ordinary_counters SET counter=2,claim_id='verified-role-claim'").run();
  const witness = {...original("target-successor"),platform,expires_at_ms:enrolling.expires_at_ms};
  const token = "11".repeat(32);
  const native = {version:NATIVE_VERSION,core_purpose_id:"purpose-current",operation_id:crypto.randomUUID(),generation:"one",revision:1,
   token_role:"host_app_wake",target:{host_bundle_id:"dev.djconnect.ios",installation_id:originalRole.host_installation_id},
   platform,apns_environment:"sandbox",native_key_id_b64:sdkID,native_token_sha256:await hexDigest(new Uint8Array(32).fill(17)),
   original_wake_issued_at_ms:before,original_wake_expires_at_ms:before+60_000,original_display_expires_at_ms:before+120_000,
   paired_subject_binding_sha256:"1".repeat(64),owner_binding:"2".repeat(64),device_binding:"3".repeat(64),source_binding:"4".repeat(64),
   selected_ha_origin_sha256:"5".repeat(64),identity_policy_sha256:"6".repeat(64),deployment_policy_sha256:"7".repeat(64)};
  const encryption = base64Encode(new Uint8Array(32).fill(7));
  const pairedOrigin: OrdinaryOriginOriginal = {
   version:1,ha_install_id:installation,transport_operation_id:transport,pairing_generation:"pair-generation",
   role_operation_id:roleID,selected_ha_origin_sha256:native.selected_ha_origin_sha256,
   session_binding_sha256:witness.session_binding_sha256,consent_generation:witness.consent_generation,
   original_authorize_request_sha256:witness.original_authorize_request_sha256,issued_at_ms:Date.now(),expires_at_ms:witness.expires_at_ms,
  };
  const providerKey=await signingKeyPair();
  const pem=base64Encode(await binaryKey("pkcs8",providerKey.privateKey));
  const selected={...env,...(project?{PROJECT_RELEASE_CATALOG_AUTHORITY:pin}:{}),NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_HOST_WAKE_ENABLED:"1",
   ORDINARY_HOST_WAKE_TOKEN_ENCRYPTION_KEY:encryption,ORDINARY_HOST_WAKE_SANDBOX_APNS_KEY_ID:"ABCDEFGHIJ",
   ORDINARY_HOST_WAKE_SANDBOX_APNS_PRIVATE_KEY:`-----BEGIN PRIVATE KEY-----\n${pem}\n-----END PRIVATE KEY-----`};
  const send = (action:string,value:unknown,bindings:Env=selected)=>worker.fetch(
   new Request("https://api.djconnect.dev"+ordinaryTargetPrefix+action,
    {method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},body:canonical(value)}),
   bindings,createExecutionContext());
  const input = {version:1,role_operation_id:roleID,current_witness:witness,native_original:native,
   ...(retainSession ? {retain_session:true} : {})};
  expect((await send("challenge",input))?.status).toBe(503);
  const sendOrigin = (action: string, value: Record<string,unknown>, bindings: Env = selected) => worker.fetch(
   new Request("https://api.djconnect.dev" + ordinaryOriginPrefix + action, {
    method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},
    body:canonical({version:1,original:pairedOrigin,current_witness:witness,...value}),
   }),bindings,createExecutionContext());
  expect((await sendOrigin("challenge",{},env)).status).toBe(503);
  expect((await sendOrigin("challenge",{current_witness:enrolling,original:{...pairedOrigin,
   expires_at_ms:enrolling.expires_at_ms}})).status).toBe(503);
  expect((await post("confirm",await makeProof(witness,{counter:3}))).status).toBe(200);
  if(project) {
   const projection=await selectWakeDistribution(env.DB,{original:witness,assertedBundleVersion:"90101",expiresAt:witness.expires_at_ms},
    Date.now,new AbortController().signal,pin);
   const qualified=await env.DB.prepare(`SELECT ${currentDistribution(pin)} AS admitted FROM native_paired_transport_originals p
    JOIN host_wake_ordinary_witnesses w ON w.credential_id=p.credential_id WHERE w.operation_id=?`)
    .bind(projection.signedEnvironmentReceiptSha256,witness.operation_id).first();
   expect(qualified).toEqual({admitted:1});
   if(platform==="ios") {
    await env.DB.prepare("UPDATE apple_project_push_releases SET retired=1 WHERE build='89101'").run();
    expect((await sendOrigin("challenge",{})).status).toBe(503);
    await env.DB.prepare("UPDATE apple_project_push_releases SET retired=0 WHERE build='89101'").run();
   }
   await env.DB.prepare("UPDATE ordinary_activity_targets SET session_binding_sha256='another'").run();
   expect((await sendOrigin("challenge",{})).status).toBe(503);
   await env.DB.prepare("UPDATE ordinary_activity_targets SET session_binding_sha256=?").bind(witness.session_binding_sha256).run();
   await env.DB.prepare("UPDATE ordinary_activity_targets SET consent_generation='old'").run();
   expect((await sendOrigin("challenge",{})).status).toBe(503);
   await env.DB.prepare("UPDATE ordinary_activity_targets SET consent_generation=?").bind(witness.consent_generation).run();
  }
  const issued = await sendOrigin("challenge",{});
  expect(issued.status).toBe(200);
  const originChallenge = await issued.json<OrdinaryOriginChallenge>();
  const pairedOriginTranscript = ordinaryOriginSigningBytes(originChallenge,pairedOrigin);
  expect((await sendOrigin("confirm",{challenge:originChallenge,
   core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,pairedOriginTranscript)),
   apple_proof:{key_id_b64:await keyId(apple.publicKey),public_key_spki_b64:await spki(apple.publicKey),
    assertion_b64:await appAttestAssertion(apple,pairedOriginTranscript,4,"90101")},
  }))?.status).toBe(200);
  const policyInput = {version:1,role_operation_id:roleID,current_witness:witness,
   selected_ha_origin_sha256:native.selected_ha_origin_sha256,origin_challenge_id:originChallenge.challenge_id};
  expect((await send("policy",{...policyInput,origin_challenge_id:crypto.randomUUID()})).status).toBe(503);
  expect((await send("challenge",input)).status).toBe(503);
  const policy = await send("policy",policyInput);
  expect(policy.status).toBe(200);
  const derived = await policy.json<{identity_policy_sha256:string;deployment_policy_sha256:string}>();
  expect(derived).toMatchObject({state:"qualified",role_operation_id:roleID,origin_challenge_id:originChallenge.challenge_id,
   current_witness_sha256:await sha256Hex(canonical(witness)),selected_ha_origin_sha256:native.selected_ha_origin_sha256});
  native.identity_policy_sha256 = derived.identity_policy_sha256;
  native.deployment_policy_sha256 = derived.deployment_policy_sha256;
  expect((await send("challenge",{...input,native_original:{...native,selected_ha_origin_sha256:"6".repeat(64)}}))?.status).toBe(503);
  expect((await send("challenge",input,{...selected,ORDINARY_HOST_WAKE_SANDBOX_APNS_KEY_ID:"JIHGFEDCBA"})).status).toBe(503);
  const missing = await send("challenge",{...input,role_operation_id:"missing"});
  expect(missing?.status).toBe(503);
  const response = (await send("challenge",input))!;
  expect(response.status).toBe(200);
  const challenge = await response.json<{challenge_id:string;lease_expires_at_ms?:number}>();
  if (retainSession) {
   expect(challenge.lease_expires_at_ms).toBeGreaterThan(witness.expires_at_ms);
   expect(challenge.lease_expires_at_ms).toBeLessThanOrEqual(native.original_wake_expires_at_ms);
  } else {
   expect(challenge).not.toHaveProperty("lease_expires_at_ms");
  }
  const transcript = ordinaryTargetSigningBytes(challenge,native,witness);
  const command = {version:WAKE_VERSION,purpose_id:native.core_purpose_id,operation_id:native.operation_id,generation:native.generation,
   revision:native.revision,token_role:native.token_role,target:native.target,apns_environment:native.apns_environment,apns_token:token};
  const confirm = {...input,command,challenge_id:challenge.challenge_id,core_signature_b64url:base64Url(
   await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,transcript)),
   native_assertion_b64:await appAttestAssertion(sdk,transcript,1,"90101")};
  expect((await send("confirm",{...confirm,command:{...command,apns_token:"22".repeat(32)}}))?.status).toBe(503);
  expect((await send("confirm",{...confirm,native_assertion_b64:await appAttestAssertion(apple,transcript,1,"90101")}))?.status).toBe(503);
  const registered = (await Promise.all([send("confirm",confirm),send("confirm",confirm)]));
  expect(registered.map(reply => reply?.status).sort()).toEqual([200,503]);
  const positive = registered.find(reply=>reply?.status===200)!;
  expect(positive.headers.get("x-djconnect-host-wake-request-sha256")).toMatch(/^[a-f0-9]{64}$/);
  expect(await positive.json()).toMatchObject({operation_state:"registered",provider_status:null,
   transport_expires_at_ms:challenge.lease_expires_at_ms ?? null});
  const encrypted = (await env.DB.prepare("SELECT token_ciphertext,token_nonce,original_json FROM ordinary_host_wake_targets WHERE state='registered'")
   .first<{token_ciphertext:string;token_nonce:string;original_json:string}>())!;
  expect(encrypted.token_ciphertext).not.toContain(token);
  expect(await unseal(encrypted.token_ciphertext,encrypted.token_nonce,encryption,ordinaryTargetAAD(credential.id,roleID,encrypted.original_json,originChallenge.challenge_id))).toBe(token);
  expect(await env.DB.prepare("SELECT native_assertion_counter FROM ordinary_host_wake_role_jobs").first()).toEqual({native_assertion_counter:1});
  expect(await env.DB.prepare("SELECT paired_origin_challenge_id FROM ordinary_host_wake_targets WHERE state='registered'").first())
   .toEqual({paired_origin_challenge_id:originChallenge.challenge_id});

  const observations:{url:string;init:RequestInit}[]=[];
  vi.spyOn(globalThis,"fetch").mockImplementation(async (url,init)=>{
   observations.push({url:String(url),init:init!});
   return new Response(null,{status:200});
  });
  const wakeCall=(action:string,value:unknown,bindings:Env=selected)=>worker.fetch(
   new Request("https://api.djconnect.dev/v1/push/host-app-wake/enrollment/ordinary/wake/"+action,
    {method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},body:canonical(value)}),
    bindings,createExecutionContext());
  expect((await wakeCall("challenge",{},env)).status).toBe(503);
  expect((await wakeCall("challenge",{}, {...env,NATIVE_PAIRED_TRANSPORT_ENABLED:"1",ORDINARY_HOST_WAKE_ENABLED:"1",
   ORDINARY_ACTIVITYKIT_SANDBOX_APNS_PRIVATE_KEY:selected.ORDINARY_HOST_WAKE_SANDBOX_APNS_PRIVATE_KEY})).status).toBe(503);
  async function wakeProof(operation:string, active=witness, purpose=native.core_purpose_id) {
   const command={version:WAKE_VERSION,purpose_id:purpose,operation_id:operation,generation:native.generation,
    revision:native.revision,event:"direct_rich_refresh" as const};
   const commandDigest=await sha256Hex(canonical(["DJC-HOST-WAKE-API-REQUEST-V1","POST",SERVER_PREFIX+"wake",command]));
   const nonce=(await wakeCall("challenge",{version:1,role_operation_id:roleID,wake_operation_id:operation,
    session_binding_sha256:active.session_binding_sha256,wake_request_sha256:commandDigest}))!;
   expect(nonce.status).toBe(200);
   const scoped=await nonce.json() as {wake_request_sha256:string};
   return {...scoped,command,role_core_signature_b64url:base64Url(
    await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,ordinaryOutboundWakeSigningBytes(scoped,command)))};
  }
  const unqualified = await wakeProof("stale-unqualified-target");
  await env.DB.prepare("UPDATE ordinary_host_wake_targets SET paired_origin_challenge_id=NULL").run();
  expect((await wakeCall("dispatch",unqualified)).status).toBe(503);
  expect(observations).toHaveLength(0);
  await env.DB.prepare("UPDATE ordinary_host_wake_targets SET paired_origin_challenge_id=?")
   .bind(crypto.randomUUID()).run();
  const alteredOrigin = await wakeProof("altered-target-origin");
  expect((await wakeCall("dispatch",alteredOrigin)).status).toBe(503);
  expect(observations).toHaveLength(0);
  await env.DB.prepare("UPDATE ordinary_host_wake_targets SET paired_origin_challenge_id=?")
   .bind(originChallenge.challenge_id).run();
  if(project) {
   const retired=await wakeProof("revoked-before-dispatch");
   await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)").bind(pin).run();
   expect((await wakeCall("dispatch",retired)).status).toBe(503);
   expect(observations).toHaveLength(0);
   await env.DB.prepare("DELETE FROM apple_project_push_release_revoked_authorities WHERE authority=?").bind(pin).run();
  }
  const wakeRequest=await wakeProof("single-ordinary-wake");
  expect((await wakeCall("dispatch",{...wakeRequest,command:{...wakeRequest.command,generation:"wrong"}}))?.status).toBe(503);
  if (retainSession) {
   await env.DB.prepare("UPDATE host_wake_ordinary_witnesses SET expires_at_ms=1").run();
   await env.DB.prepare("UPDATE ordinary_host_wake_origin_challenges SET proof_expires_at_ms=1").run();
  }
  const responses=await Promise.all([wakeCall("dispatch",wakeRequest),wakeCall("dispatch",wakeRequest)]);
  expect(responses.map(r=>r?.status).sort()).toEqual([200,503]);
  const accepted=responses.find(r=>r?.status===200)!;
  expect(accepted.headers.get("x-djconnect-host-wake-request-sha256")).toBe(wakeRequest.wake_request_sha256);
  expect(await accepted.json()).toMatchObject({operation_state:"provider_accepted",provider_status:200});
  expect(observations).toHaveLength(1);
  expect(observations[0].url).toBe("https://api.sandbox.push.apple.com/3/device/"+token);
  expect(new Headers(observations[0].init.headers).get("apns-topic")).toBe("dev.djconnect.ios");
  expect(new Headers(observations[0].init.headers).get("apns-push-type")).toBe("background");
  expect(observations[0].init.body).toBe('{"aps":{"content-available":1}}');
  if (retainSession) {
   const expiredProof=await wakeProof("expired-session-lease");
   await env.DB.prepare("UPDATE ordinary_host_wake_targets SET challenge_json=json_set(challenge_json,'$.lease_expires_at_ms',1)").run();
   expect((await wakeCall("dispatch",expiredProof)).status).toBe(503);
   await env.DB.prepare("UPDATE ordinary_host_wake_targets SET challenge_json=json_set(challenge_json,'$.lease_expires_at_ms',?)")
    .bind(challenge.lease_expires_at_ms!).run();
  }
  if(samePurpose && platform==="ios") {
   // The challenge can contain only the command digest. Capture the full
   // eligible set at the bound, then refuse an oversized set altogether.
   const populate=async (first:number,last:number) => env.DB.prepare(`WITH RECURSIVE seq(i) AS
    (SELECT ? UNION ALL SELECT i+1 FROM seq WHERE i<?)
    INSERT INTO ordinary_host_wake_targets (credential_id,role_operation_id,purpose_id,register_operation_id,
     original_json,witness_json,challenge_json,distribution_receipt_sha256,challenge_expires_at_ms,
     purpose_expires_at_ms,state,token_ciphertext,token_nonce,paired_origin_challenge_id)
    SELECT credential_id,role_operation_id,'extra-'||i,'registration-'||i,original_json,witness_json,challenge_json,
     distribution_receipt_sha256,challenge_expires_at_ms,purpose_expires_at_ms,state,token_ciphertext,token_nonce,
     'origin-'||i FROM ordinary_host_wake_targets CROSS JOIN seq WHERE purpose_id=?`)
    .bind(first,last,native.core_purpose_id).run();
   await populate(1,63);
   await wakeProof("bounded-origins");
   expect(await env.DB.prepare("SELECT json_array_length(admitted_origins_json) n FROM ordinary_host_wake_attempts WHERE wake_operation_id='bounded-origins'")
    .first()).toEqual({n:64});
   await populate(64,64);
   expect((await wakeCall("challenge",{version:1,role_operation_id:roleID,wake_operation_id:"overflow",
    session_binding_sha256:witness.session_binding_sha256,wake_request_sha256:"6".repeat(64)})).status).toBe(503);
   await env.DB.prepare("DELETE FROM ordinary_host_wake_targets WHERE purpose_id<>?").bind(native.core_purpose_id).run();
  }
  const withdrawnProof=await wakeProof("withdrawn-ordinary-wake");
  if(project) {
   // A second session needs fresh proof by the same two device keys. No new
   // attestation, key rotation, target inheritance or native evidence extension.
   const next={...original("session-b"),platform,...(samePurpose?{}:{consent_generation:"session-b-consent",
    session_binding_sha256:"6".repeat(64),original_authorize_request_sha256:"7".repeat(64)})};
   await env.DB.prepare("UPDATE ordinary_activity_targets SET session_binding_sha256=?,consent_generation=?,original_json=json_set(original_json,'$.original_authorize_request_sha256',?)")
    .bind(next.session_binding_sha256,next.consent_generation,next.original_authorize_request_sha256).run();
   // The current pair outlives the previous receipt. Never reset its highest assertion.
   await env.DB.prepare("UPDATE host_wake_ordinary_counters SET expires_at_ms=1").run();
   expect((await post("confirm",await makeProof({...next,operation_id:crypto.randomUUID()},{counter:3}))).status).toBe(403);
   expect((await post("confirm",await makeProof(next,{counter:8}))).status).toBe(200);
   expect(await env.DB.prepare("SELECT c.counter,c.expires_at_ms=p.evidence_expires_at_ms AS fresh FROM host_wake_ordinary_counters c JOIN native_paired_transport_originals p ON c.apple_key_sha256=p.apple_key_sha256").first()).toEqual({counter:8,fresh:1});
   const request=(path:string,value:unknown)=>worker.fetch(new Request("https://api.djconnect.dev"+path,{
    method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},body:canonical(value),
   }),selected,createExecutionContext());
   const nextOffer=await request(ordinaryHostWakeOfferPath,next);
   expect(nextOffer.status).toBe(200);
   const {offer_id}=await nextOffer.json<{offer_id:string}>();
   const renew={version:1,offer_id,current_witness:next,resume:true,selected_ha_origin_sha256:native.selected_ha_origin_sha256,
    native_key_id_b64:sdkID,host_installation_id:originalRole.host_installation_id};
   const begin=(value:unknown)=>request(ordinaryNativeRolePrefix+"challenge",value);
   expect((await begin({...renew,host_installation_id:"another"})).status).toBe(503);
   expect((await begin({...renew,native_key_id_b64:await keyId(apple.publicKey)})).status).toBe(503);
   expect((await begin({...renew,role_operation_id:"caller-supplied"})).status).toBe(503);
   const fresh=await begin(renew);
   expect(fresh.status).toBe(200);
   const rebind=await fresh.json<Record<string,unknown>>();
   expect(rebind).toMatchObject({resume:true,role_operation_id:roleID,selected_ha_origin_sha256:native.selected_ha_origin_sha256});
   const signed=ordinaryNativeRoleSigningBytes(rebind,next);
   expect(new TextDecoder().decode(signed)).toContain("DJC-HOST-WAKE-ORDINARY-NATIVE-ROLE-RESUME-V1");
   const completion={version:1,offer_id,role_operation_id:roleID,current_witness:next,
    core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,signed)),
    neutral_apple_proof:{key_id_b64:await keyId(apple.publicKey),public_key_spki_b64:await spki(apple.publicKey),
     assertion_b64:await appAttestAssertion(apple,signed,9,"90101")},
    native_assertion_b64:await appAttestAssertion(sdk,signed,2,"90101")};
   const finish=(value:unknown)=>request(ordinaryNativeRolePrefix+"complete",value);
   expect((await finish({...completion,native_attestation_b64:"ambiguous"})).status).toBe(503);
   expect((await finish({...completion,role_operation_id:"other"})).status).toBe(503);
   const completed=await Promise.all([finish(completion),finish(completion)]);
   expect(completed.map(r=>r.status).sort()).toEqual([200,503]);
   expect(await completed.find(r=>r.ok)!.json()).toMatchObject({state:"verified",role_operation_id:roleID,
    consent_generation:next.consent_generation,session_binding_sha256:next.session_binding_sha256});
   expect(await env.DB.prepare("SELECT native_assertion_counter,native_evidence_expires_at_ms FROM ordinary_host_wake_role_jobs WHERE state='verified'").first())
    .toEqual({native_assertion_counter:2,native_evidence_expires_at_ms:before+60_000});
   if(!samePurpose) expect(await env.DB.prepare("SELECT state,token_nonce,token_ciphertext FROM ordinary_host_wake_targets").first())
    .toEqual({state:"withdrawn",token_nonce:null,token_ciphertext:null});
   expect((await finish(completion)).status).toBe(503);
   if(!samePurpose) expect((await wakeCall("dispatch",withdrawnProof)).status).toBe(503);
   const successor={...next,operation_id:crypto.randomUUID(),issued_at_ms:Date.now()};
   expect((await post("confirm",await makeProof(successor,{counter:10}))).status).toBe(200);
   const newOrigin={...pairedOrigin,session_binding_sha256:next.session_binding_sha256,consent_generation:next.consent_generation,
    original_authorize_request_sha256:next.original_authorize_request_sha256,issued_at_ms:Date.now(),expires_at_ms:next.expires_at_ms};
   const context={original:newOrigin,current_witness:successor};
   expect((await sendOrigin("challenge",{...context,original:{...newOrigin,selected_ha_origin_sha256:"f".repeat(64)}})).status).toBe(503);
   const freshOrigin=await sendOrigin("challenge",context);
   expect(freshOrigin.status).toBe(200);
   const nonce=await freshOrigin.json<OrdinaryOriginChallenge>();
   const signedOrigin=ordinaryOriginSigningBytes(nonce,newOrigin);
   expect((await sendOrigin("confirm",{...context,challenge:nonce,
    core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,signedOrigin)),
    apple_proof:{key_id_b64:await keyId(apple.publicKey),public_key_spki_b64:await spki(apple.publicKey),
     assertion_b64:await appAttestAssertion(apple,signedOrigin,11,"90101")}})).status).toBe(200);
   const secondPolicy=await send("policy",{...policyInput,current_witness:successor,origin_challenge_id:nonce.challenge_id});
   expect(secondPolicy.status).toBe(200);
   const scope=await secondPolicy.json<typeof derived>();
   const secondTarget={...native,core_purpose_id:samePurpose?native.core_purpose_id:crypto.randomUUID(),
    operation_id:crypto.randomUUID(),original_wake_issued_at_ms:Date.now(),
    identity_policy_sha256:scope.identity_policy_sha256,deployment_policy_sha256:scope.deployment_policy_sha256};
   const secondInput={...input,native_original:secondTarget,current_witness:successor};
   if(samePurpose) {
    expect((await send("challenge",secondInput)).status).toBe(503); // Prior lease remains live.
    const expire=()=>env.DB.prepare("UPDATE ordinary_host_wake_targets SET challenge_json=json_set(challenge_json,'$.lease_expires_at_ms',CAST(? AS INTEGER))")
     .bind(before+1).run();
    await env.DB.prepare("UPDATE ordinary_host_wake_targets SET challenge_json=json_remove(challenge_json,'$.lease_expires_at_ms')").run();
    expect((await send("challenge",secondInput)).status).toBe(503);
    await expire();
    for(const state of ["pending","withdrawn"]) {
     await env.DB.prepare("UPDATE ordinary_host_wake_targets SET state=?").bind(state).run();
     expect((await send("challenge",secondInput)).status).toBe(503);
    }
    await env.DB.prepare("UPDATE ordinary_host_wake_targets SET state='registered'").run();
    for(const other of [{operation_id:native.operation_id},{generation:"other"},{native_token_sha256:"f".repeat(64)},
     {owner_binding:"e".repeat(64)},{source_binding:"9".repeat(64)},{original_display_expires_at_ms:before+150_000}]) {
     expect((await send("challenge",{...secondInput,native_original:{...secondTarget,...other}})).status).toBe(503);
    }
    const {retain_session:_retained,...nonretained}=secondInput;
    expect((await send("challenge",nonretained)).status).toBe(503);
    expect(await env.DB.prepare(`SELECT
     json_type(a.challenge_json,'$.lease_expires_at_ms')='integer' AS integer_lease,
     json_extract(r.consent_json,'$.issued_at_ms')>=json_extract(a.challenge_json,'$.lease_expires_at_ms') AS fresh_role,
     json_remove(a.original_json,'$.operation_id','$.original_wake_issued_at_ms')=
       json_remove(?,'$.operation_id','$.original_wake_issued_at_ms') AS same_original,
     json_remove(a.witness_json,'$.operation_id','$.issued_at_ms','$.expires_at_ms')=
       json_remove(?,'$.operation_id','$.issued_at_ms','$.expires_at_ms') AS same_witness
     FROM ordinary_host_wake_targets a JOIN ordinary_host_wake_role_jobs r ON r.role_operation_id=a.role_operation_id`)
     .bind(canonical(secondTarget),canonical(successor)).first())
     .toEqual({integer_lease:1,fresh_role:1,same_original:1,same_witness:1});
    expect((await wakeCall("dispatch",withdrawnProof)).status).toBe(503);
   }
   const contenders=await Promise.all([send("challenge",secondInput),send("challenge",secondInput)]);
   expect(contenders.map(r=>r.status).sort()).toEqual([200,503]);
   const secondChallenge=contenders.find(response=>response.ok)!;
   expect(secondChallenge.status).toBe(200);
   if(samePurpose) {
    expect(await env.DB.prepare("SELECT state,register_operation_id,token_ciphertext,token_nonce FROM ordinary_host_wake_targets")
     .first()).toEqual({state:"pending",register_operation_id:secondTarget.operation_id,token_ciphertext:null,token_nonce:null});
    expect((await send("confirm",confirm)).status).toBe(503);
   }
   const nextChallenge=await secondChallenge.json<{challenge_id:string}>();
   const nextTranscript=ordinaryTargetSigningBytes(nextChallenge,secondTarget,successor);
   expect((await send("confirm",{...secondInput,challenge_id:nextChallenge.challenge_id,
    command:{...command,purpose_id:secondTarget.core_purpose_id,operation_id:secondTarget.operation_id},
    core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,nextTranscript)),
    native_assertion_b64:await appAttestAssertion(sdk,nextTranscript,3,"90101")})).status).toBe(200);
   if(samePurpose) {
    expect((await wakeCall("dispatch",withdrawnProof)).status).toBe(503);
    expect(observations).toHaveLength(1);
    expect(await env.DB.prepare("SELECT state,paired_origin_challenge_id FROM ordinary_host_wake_targets")
     .first()).toEqual({state:"registered",paired_origin_challenge_id:nonce.challenge_id});
   }
   const final=await wakeProof("renewed-session",successor,secondTarget.core_purpose_id);
   expect((await wakeCall("dispatch",final)).status).toBe(200);
   expect((await wakeCall("dispatch",final)).status).toBe(503);
  }
  const withdrawn=await worker.fetch(new Request("https://api.djconnect.dev"+ordinaryHostWakeWitnessPrefix+"withdraw",{
   method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},
   body:canonical({version:1,transport_operation_id:transport,consent_generation:generation}),
  }),selected,createExecutionContext());
  expect(withdrawn.status).toBe(200);
  expect((await wakeCall("dispatch",withdrawnProof))?.status).toBe(503);
  expect(observations).toHaveLength(project?2:1);
 });

 it("requires paired Core possession solely for first Host Wake issuance",async () => {
  await pair();
  const proof=await makeProof();
  const {neutral_core_signature_b64url:possession,...without}=proof;
  expect(possession).toBeTypeOf("string");
  expect((await post("confirm",without)).status).toBe(403);
  expect((await post("confirm",{...proof,neutral_core_signature_b64url:proof.core_signature_b64url})).status).toBe(403);
  expect((await post("confirm",proof)).status).toBe(200);
  // Only this fixture starts after the separate native role was actually accepted.
  await env.DB.prepare(`INSERT INTO ordinary_host_wake_role_jobs
   (credential_id,credential_hash,ha_install_id,offer_id,role_operation_id,transport_operation_id,pairing_generation,native_key_sha256,
    consent_json,challenge_json,distribution_receipt_sha256,expires_at_ms,state,role_core_public_key_spki_b64)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(credential.id,credential.tokenHash,installation,"retained-offer","retained-host-role",
   transport,"pair-generation","d".repeat(64),"{}","{}","c".repeat(64),Date.now()-1,"verified",await spki(roleCore.publicKey)).run();
  expect((await post("challenge",{...original("different-role"),role_core_key_thumbprint:"9".repeat(64)})).status).toBe(503);
  const later=await makeProof(original("same-role"),{counter:2});
  expect(later).not.toHaveProperty("neutral_core_signature_b64url");
  expect((await post("confirm",{...later,neutral_core_signature_b64url:possession})).status).toBe(403);
  expect((await post("confirm",later)).status).toBe(200);
 });

 it("cannot advance the saved Apple counter with an older or previously used assertion",async () => {
  await pair();
  expect((await post("confirm",await makeProof(original("first"),{counter:3}))).status).toBe(200);
  expect((await post("confirm",await makeProof(original("second"),{counter:3}))).status).toBe(403);
  expect((await post("confirm",await makeProof(original("third"),{counter:2}))).status).toBe(403);
  expect((await post("confirm",await makeProof(original("fourth"),{counter:4}))).status).toBe(200);
  expect(await env.DB.prepare("SELECT counter FROM host_wake_ordinary_counters").first()).toEqual({counter:4});
 });

 it.each([{build:"1"},{build:"40540",claimedBuild:"90101"},{category:2},{wrongSession:true}])("rejects a signed assertion outside exact current context: %j",async options => {
  await pair();
  expect((await post("confirm",await makeProof(undefined,options))).status).toBe(403);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM host_wake_ordinary_counters").first()).toEqual({n:0});
 });

 it("rejects another real signing key even when the proof repeats the pinned identifier",async () => {
  await pair();
  const other = await signingKeyPair();
  const proof = await makeProof(undefined,{appleKey:other,keyId:await keyId(apple.publicKey)});
  expect((await post("confirm",proof)).status).toBe(503);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM host_wake_ordinary_counters").first()).toEqual({n:0});
 });

 it("atomically claims one counter across different simultaneously signed originals",async () => {
  await pair();
  const first = await makeProof(original("concurrent-first"),{counter:3});
  const second = await makeProof(original("concurrent-second"),{counter:3});
  const responses = await Promise.all([post("confirm",first),post("confirm",second)]);
  expect(responses.filter(response => response.status === 200)).toHaveLength(1);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM host_wake_ordinary_witnesses WHERE state='verified'").first()).toEqual({n:1});
  expect(await env.DB.prepare("SELECT counter FROM host_wake_ordinary_counters").first()).toEqual({counter:3});
 });

 it("will not advance the counter when the exact consent is withdrawn at final write",async () => {
  await pair();
  const proof = await makeProof();
  let confirming = false;
  let withdrawn = false;
  const connection = new Proxy(env.DB,{get(target,key) {
   if (key === "prepare") return (sql: string) => {
    if (sql.includes("SET state='verified',assertion_counter")) confirming = true;
    return target.prepare(sql);
   };
   if (key === "batch") return async (commands: D1PreparedStatement[]) => {
    if (confirming && !withdrawn) {
     const response = await post("withdraw",{version:1,transport_operation_id:transport,consent_generation:generation});
     expect(response.status).toBe(200);
     withdrawn = true;
    }
    return target.batch(commands);
   };
   const value = Reflect.get(target,key,target);
   return typeof value === "function" ? value.bind(target) : value;
  }});
  expect((await post("confirm",proof,credential.token,connection)).status).toBe(503);
  expect(withdrawn).toBe(true);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM host_wake_ordinary_counters").first()).toEqual({n:0});
  expect(await env.DB.prepare("SELECT state FROM host_wake_ordinary_witnesses").first()).toEqual({state:"retired"});
 });

 it("fails closed for pending pairing, cross-environment and sibling credential",async () => {
  await pair("sandbox",false);
  expect((await post("challenge",original("first"))).status).toBe(503);
  await env.DB.prepare("DELETE FROM native_paired_transport_originals").run();
  await pair();
  expect((await post("challenge",{...original("second"),apns_environment:"production"})).status).toBe(503);
  const other = await issueInstallToken(env.DB,{ha_install_id:installation});
  expect((await post("challenge",original("third"),other.token)).status).toBe(503);
 });

 it("withdraws only the exact consent generation and blocks future challenge and late proof",async () => {
  await pair();
  const proof = await makeProof();
  const withdrawn = await post("withdraw",{version:1,transport_operation_id:transport,consent_generation:generation});
  expect(withdrawn.status).toBe(200);
  expect((await post("confirm",proof)).status).toBe(503);
  expect((await post("challenge",original("new-context"))).status).toBe(503);
  expect((await post("challenge",{...original("fresh-opt-in"),consent_generation:"other-generation"})).status).toBe(200);
 });
});

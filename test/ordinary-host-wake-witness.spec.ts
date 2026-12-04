import cbor from "cbor";
import * as pki from "pkijs";
import {env} from "cloudflare:test";
import {beforeAll,beforeEach,describe,expect,it} from "vitest";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import pairSchema from "../src/native-push/paired-transport.sql?raw";
import witnessSchema from "../src/host-wake-receiving/ordinary-paired-witness.sql?raw";
import distributionSchema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import offerSchema from "../src/host-wake-receiving/ordinary-issuer.sql?raw";
import roleSchema from "../src/host-wake-receiving/ordinary-native-role.sql?raw";
import {createOrdinaryNativeRoleHttp,ordinaryNativeRolePrefix,ordinaryNativeRoleSigningBytes} from "../src/host-wake-receiving/ordinary-native-role";
import {createOrdinaryHostWakeIssuer,ordinaryHostWakeOfferPath,ordinaryHostWakeReadinessPath} from "../src/host-wake-receiving/ordinary-issuer";
import {base64Encode,base64Url,sha256Hex} from "../src/crypto";
import {issueInstallToken} from "../src/repositories/installTokens";
import {canonical} from "../src/surface-push/wire";
import {createOrdinaryHostWakeWitnessHttp,ordinaryHostWakeSigningBytes,ordinaryHostWakeWitnessPrefix,resolveOrdinaryHostWakeWitness}
 from "../src/host-wake-receiving/ordinary-paired-witness";

const signatureAlgorithm = {name:"ECDSA",hash:"SHA-256"};
const keyAlgorithm = {name:"ECDSA",namedCurve:"P-256"};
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
const spki = async (key: CryptoKey) => base64Encode(await crypto.subtle.exportKey("spki",key));
const keyId = async (key: CryptoKey) => base64Encode(await digest(await crypto.subtle.exportKey("raw",key)));

function post(action: string, value: unknown, token = credential.token, db = env.DB) {
 const handler = createOrdinaryHostWakeWitnessHttp(db,() => true);
 return handler(new Request("https://api.djconnect.dev" + ordinaryHostWakeWitnessPrefix + action, {
  method:"POST", headers:{authorization:"Bearer " + token,"content-type":"application/json"}, body:canonical(value),
 })).then(response => response!);
}

const original = (operation: string) => {
 const at = Date.now();
 return {version:1,transport_operation_id:transport,operation_id:operation,platform:"ipados",apns_environment:"sandbox",
  consent_generation:generation,role_core_key_thumbprint:roleThumbprint,session_binding_sha256:"a".repeat(64),original_authorize_request_sha256:"b".repeat(64),
  issued_at_ms:at,expires_at_ms:at+10_000};
};

async function pair(environment = "sandbox", hasReceipt = true) {
 const until = Date.now()+60_000;
 const fingerprint = (await digest(await crypto.subtle.exportKey("spki",core.publicKey))).toHex();
 const native = {client_type:"ios",apns_environment:environment,core_key_thumbprint:fingerprint,pairing_generation:"pair-generation"};
 const receipt = {version:1,state:"registered",audience:"djconnect-installation-paired-transport",operation_id:transport,
  ha_install_id:installation, install_credential_id:credential.id,evidence_expires_at_ms:until,...native};
 // The fixture starts directly after genuine neutral enrollment. The ordinary
 // challenge below still requires both actual P256 signatures and counter CAS.
 await env.DB.prepare(`INSERT INTO native_paired_transport_originals(credential_id,credential_hash,ha_install_id,operation_id,
  pairing_generation,pair_binding,original_json,challenge_json,challenge_expires_at_ms,core_public_spki,evidence_expires_at_ms,
  apple_key_sha256,receipt_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(credential.id,credential.tokenHash,installation,transport,
  native.pairing_generation,"c".repeat(64),canonical(native),"{}",until,await spki(core.publicKey),until,
  await sha256Hex(await keyId(apple.publicKey)),hasReceipt ? canonical(receipt) : null).run();
}

async function makeProof(source = original("ordinary-original"), options: {
 counter?: number; build?: string; claimedBuild?: string; category?: number; appleKey?: CryptoKeyPair; keyId?: string; wrongSession?: boolean;
} = {}) {
 const response = await post("challenge",source);
 expect(response.status).toBe(200);
 const challenge = await response.json();
 const coreTranscript = ordinaryHostWakeSigningBytes(challenge,source);
 const appleTranscript = ordinaryHostWakeSigningBytes(challenge,options.wrongSession ? {...source,session_binding_sha256:"d".repeat(64)} : source);
 const selected = options.appleKey ?? apple;
 const props = cbor.encode(new Map<string,unknown>([["apple_bundle_version_01",options.build??"90101"],
  ["apple_validation_category_01",Buffer.from([options.category??3,0,0,0])]]));
 const auth = new Uint8Array(37+props.length);
 auth.set(await digest(Uint8Array.from(new TextEncoder().encode(app))));
 auth[32]=0xc0;
 new DataView(auth.buffer).setUint32(33,options.counter??1,false);
 auth.set(props,37);
 const combined = new Uint8Array(auth.length+32);
 combined.set(auth);
 combined.set(await digest(appleTranscript),auth.length);
 const signature = await crypto.subtle.sign(signatureAlgorithm,selected.privateKey,await digest(combined));
 const assertion = cbor.encode(new Map([["signature",Buffer.from(pki.createCMSECDSASignature(signature))],
  ["authenticatorData",Buffer.from(auth)]]));
 return {version:1,transport_operation_id:transport,operation_id:source.operation_id,
  role_core_public_key_spki_b64:await spki(roleCore.publicKey),
  core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,coreTranscript)),
  apple_proof:{key_id_b64:options.keyId??await keyId(selected.publicKey),public_key_spki_b64:await spki(selected.publicKey),
   assertion_b64:base64Encode(assertion),bundle_version:options.claimedBuild??options.build??"90101"}};
}

describe("Ordinary Host Wake dual-signed currentness witness, no enrollment or provider effect", () => {
 beforeAll(async () => {
  for (const sql of [installSchema,pairSchema,witnessSchema,distributionSchema,offerSchema,roleSchema])
   for (const statement of sql.replace(/^--.*$/gm,"").split(";").map(part => part.trim()).filter(Boolean))
    await env.DB.prepare(statement).run();
 });
 beforeEach(async () => {
  for (const table of ["ordinary_host_wake_role_jobs","ordinary_host_wake_enrollment_offers","ordinary_host_wake_distributions","host_wake_ordinary_withdrawals","host_wake_ordinary_counters","host_wake_ordinary_witnesses",
   "native_paired_transport_originals","install_tokens"]) await env.DB.prepare(`DELETE FROM ${table}`).run();
  credential = await issueInstallToken(env.DB,{ha_install_id:installation});
  core = await crypto.subtle.generateKey(keyAlgorithm,true,["sign","verify"]);
  roleCore = await crypto.subtle.generateKey(keyAlgorithm,true,["sign","verify"]);
  roleThumbprint = (await digest(await crypto.subtle.exportKey("spki",roleCore.publicKey))).toHex();
  apple = await crypto.subtle.generateKey(keyAlgorithm,true,["sign","verify"]);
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

 it("returns exact read-only readiness only for an actually issued, still-current offer by the owning issuer",async () => {
  await pair();
  const source = original("ordinary-readiness");
  expect((await post("confirm",await makeProof(source))).status).toBe(200);
  const providerKey = await crypto.subtle.generateKey(keyAlgorithm,true,["sign","verify"]);
  const pem = base64Encode(await crypto.subtle.exportKey("pkcs8",providerKey.privateKey));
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
  const nativeKey = await crypto.subtle.generateKey(keyAlgorithm,true,["sign","verify"]);
  const command = {version:1,offer_id,role_operation_id:"native-role-op",current_witness:source,
   native_key_id_b64:await keyId(nativeKey.publicKey),host_installation_id:"native-ios-install-fixture"};
  expect((await native("challenge",{...command,native_key_id_b64:await keyId(apple.publicKey)}))?.status).toBe(503);
  const nativeChallenge = (await native("challenge",command))!;
  expect(nativeChallenge.status).toBe(200);
  const roleChallenge = await nativeChallenge.json();
  const transcript = ordinaryNativeRoleSigningBytes(roleChallenge,source);
  const cborProps = cbor.encode(new Map<string,unknown>([["apple_bundle_version_01","90101"],
   ["apple_validation_category_01",Buffer.from([3,0,0,0])]]));
  const authenticator = new Uint8Array(37+cborProps.length);
  authenticator.set(await digest(Uint8Array.from(new TextEncoder().encode(app))));
  authenticator[32]=0xc0;
  new DataView(authenticator.buffer).setUint32(33,2,false);
  authenticator.set(cborProps,37);
  const joined = new Uint8Array(authenticator.length+32);
  joined.set(authenticator);
  joined.set(await digest(transcript),authenticator.length);
  const realNeutralSignature = await crypto.subtle.sign(signatureAlgorithm,apple.privateKey,await digest(joined));
  const actualNeutralProof = base64Encode(cbor.encode(new Map([["signature",Buffer.from(pki.createCMSECDSASignature(realNeutralSignature))],
   ["authenticatorData",Buffer.from(authenticator)]])));
  const proof = {version:1,offer_id,role_operation_id:command.role_operation_id,current_witness:source,
   core_signature_b64url:base64Url(await crypto.subtle.sign(signatureAlgorithm,roleCore.privateKey,transcript)),
   neutral_apple_proof:{key_id_b64:await keyId(apple.publicKey),public_key_spki_b64:await spki(apple.publicKey),assertion_b64:actualNeutralProof},
   native_attestation_b64:"AA=="};
  const other = await issueInstallToken(env.DB,{ha_install_id:installation});
  expect((await native("complete",proof,"Bearer " + other.token))?.status).toBe(503);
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
  const other = await crypto.subtle.generateKey(keyAlgorithm,true,["sign","verify"]);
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

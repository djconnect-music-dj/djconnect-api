import { env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import registrationSchema from "../migrations/0001_initial.sql?raw";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import optInSchema from "../migrations/0019_app_moment_opt_in.sql?raw";
import operationSchema from "../migrations/0020_watch_moment_operations.sql?raw";
import ownerSchema from "../migrations/0021_app_moment_owner.sql?raw";
import pairedSchema from "../migrations/0027_native_paired_transport.sql?raw";
import challengeSchema from "../src/watch-moment/outbound-proof.sql?raw";
import { base64Encode, base64Url, encryptSecret, sha256Hex } from "../src/crypto";
import { issueInstallToken } from "../src/repositories/installTokens";
import type { AppEnv } from "../src/types";
import { createPortablePairedMomentsHttp } from "../src/watch-moment/portable-composition";
import { momentProducerTranscript } from "../src/watch-moment/producer-proof";
import { canonical, CATEGORY, VERSION, type MomentEvent } from "../src/watch-moment/wire";

const installation = "fixture-ha";
const op = "paired-transport-operation";
const generation = "fixture-pair-generation";
const encryption = btoa("0123456789abcdef0123456789abcdef");
const keys = {name: "ECDSA", namedCurve: "P-256"};
const signatureAlgorithm = {name: "ECDSA", hash: "SHA-256"};
const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response("{}", {status: 200}));
let core: CryptoKeyPair;
let credential: Awaited<ReturnType<typeof issueInstallToken>>;
let event: MomentEvent;
let appEnv: AppEnv;

function post(path: string, value: unknown, token = credential.token, db = env.DB) {
 const handler = createPortablePairedMomentsHttp({...appEnv, DB: db}, Date.now, fetcher);
 return handler(new Request("https://api.djconnect.dev/v1/push/"+path, {method: "POST",
  headers: {authorization: "Bearer " + token, "content-type": "application/json"}, body: canonical(value)})).then(result => result!);
}

async function pair(clientType: "ios" | "macos" = "ios", withConsent = true) {
 const device = `djconnect-${clientType}-ABCDEFGHIJKL`;
 const topic = clientType === "ios" ? "dev.djconnect.ios" : "dev.djconnect.mac";
 const spki = await crypto.subtle.exportKey("spki", core.publicKey);
 const owner = "a".repeat(64);
 const apnsEnvironment = clientType === "ios" ? "sandbox" : "production";
 const original = {version: 1, operation_id: op, pairing_generation: generation, pair_binding: "b".repeat(64),
  owner_binding: await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-OWNER-V1",installation,owner])),
  device_binding: await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-DEVICE-V1",installation,clientType,device])),
  core_key_thumbprint: new Uint8Array(await crypto.subtle.digest("SHA-256", spki)).toHex(),
  client_type: clientType, apns_environment: apnsEnvironment};
 // Synthetic provisional row for this recipient-only fixture. The dedicated
 // Worker entrypoint tests own distribution-gated first-key enrollment.
 await env.DB.prepare(`INSERT INTO native_paired_transport_originals
  (credential_id,credential_hash,ha_install_id,operation_id,pairing_generation,pair_binding,original_json,challenge_json,challenge_expires_at_ms)
  VALUES (?,?,?,?,?,?,?,?,?)`).bind(credential.id,credential.tokenHash,installation,op,generation,original.pair_binding,
   canonical(original),"{}",Date.now()+60_000).run();
 const {ciphertext, nonce, keyVersion} = await encryptSecret("e".repeat(64), encryption);
 await env.DB.prepare(`INSERT INTO registrations (id,ha_install_id,ha_user_hash,moment_owner_hash,device_id,client_type,topic,
  app_bundle_id,categories_json,apns_environment,apns_token_hash,apns_token_ciphertext,apns_token_nonce,apns_token_key_version)
  VALUES ('registration',?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(installation, owner, owner, device, clientType, topic, topic,
  JSON.stringify(withConsent ? [CATEGORY] : []), apnsEnvironment, await sha256Hex("e".repeat(64)),
  ciphertext, nonce, keyVersion).run();
 const now = Date.now();
 event = {version: VERSION, event_type: "dj_moment_published", event_id: "moment-event", ha_install_id: installation,
  ha_user_hash: owner, device_id: device, session_id: "active-session", moment_id: "proactive-moment", created_at_ms: now,
  expires_at_ms: now+60_000, locale: "nl"};
 return async () => {
  // Already-verified Apple evidence fixture. The real neutral registration
  // endpoint has no injectable positive Apple verifier or synthetic success.
  const receipt = {version: 1, state: "registered", operation_id: op, ha_install_id: installation, install_credential_id: credential.id,
   pairing_generation: generation, core_key_thumbprint: original.core_key_thumbprint, client_type: clientType,
   apns_environment: apnsEnvironment, evidence_expires_at_ms: now+60_000};
  await env.DB.prepare(`UPDATE native_paired_transport_originals SET receipt_json=?,core_public_spki=?,evidence_expires_at_ms=?
   WHERE operation_id=? AND credential_id=?`).bind(canonical(receipt), base64Encode(spki), now+60_000, op, credential.id).run();
 };
}

const challenge = (clientType = "ios", original = event, bearer = credential.token) => post(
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

describe("Portable Moments — same attested pair, exact recipient opt-in and one provider effect", () => {
 beforeAll(async () => {
  for (const sql of [registrationSchema, installSchema, optInSchema, ownerSchema, operationSchema, pairedSchema, challengeSchema]) {
   for (const statement of sql.replace(/^--.*$/gm, "").split(/;(?=\s*\n\s*\n|\s*$)/).map(part => part.trim()).filter(Boolean))
    await env.DB.prepare(statement).run();
  }
  const provider = await crypto.subtle.generateKey(keys, true, ["sign", "verify"]);
  const key = base64Encode(await crypto.subtle.exportKey("pkcs8", provider.privateKey));
  appEnv = {DB: env.DB, APNS_TEAM_ID: "fixture", APNS_KEY_ID: "fixture", APNS_TOKEN_ENCRYPTION_KEY: encryption,
   APNS_PRIVATE_KEY: `-----BEGIN PRIVATE KEY-----\n${key}\n-----END PRIVATE KEY-----`} as AppEnv;
 });
 beforeEach(async () => {
  await env.DB.batch(["app_moment_outbound_challenges", "native_paired_transport_originals", "watch_moment_operations", "registrations", "install_tokens"]
   .map(table => env.DB.prepare(`DELETE FROM ${table}`)));
  fetcher.mockClear();
  credential = await issueInstallToken(env.DB, {ha_install_id: installation});
  core = await crypto.subtle.generateKey(keys, true, ["sign", "verify"]);
 });

 it.each(["ios", "macos"] as const)("accepts one exact content-free APNs alert for %s and denies exact replay", async clientType => {
  await (await pair(clientType))();
  const proof = await consume(clientType);
  const path = `moments/outbound/${clientType}/dispatch`;
  const responses = await Promise.all([post(path, proof), post(path, proof)]);
  expect(responses.map(response => response.status).sort()).toEqual([200,403]);
  const accepted = responses.find(response => response.status === 200)!;
  expect(await accepted.json()).toMatchObject({state: "provider_accepted", provider_status: 200});
  expect(fetcher).toHaveBeenCalledOnce();
  const [url, init] = fetcher.mock.calls[0]!;
  expect(String(url)).toBe(`https://${clientType === "ios" ? "api.sandbox" : "api"}.push.apple.com/3/device/`+"e".repeat(64));
  expect(new Headers(init!.headers).get("apns-topic")).toBe(clientType === "ios" ? "dev.djconnect.ios" : "dev.djconnect.mac");
  expect(JSON.parse(String(init!.body))).toMatchObject({aps:{category:"DJCONNECT_MOMENT_V1",alert:{title:"DJConnect · Nieuw DJ Moment"}}});
  expect((await challenge(clientType)).status).toBe(409);
 });

 it("will not convert a bare installation, provisional pairing or missing opt-in to a grant", async () => {
  const finishPair = await pair("ios", false);
  expect((await challenge()).status).toBe(403);
  await finishPair();
  const proof = await consume();
  expect((await post("moments/outbound/ios/dispatch", proof)).status).toBe(403);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("does not send to a registration in a different APNs environment", async () => {
  await (await pair())();
  const proof = await consume();
  await env.DB.prepare("UPDATE registrations SET apns_environment='production'").run();
  const result = await post("moments/outbound/ios/dispatch", proof);
  expect(result.status).toBe(403);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it("rejects owner, device, credential and Watch scope substitutions", async () => {
  await (await pair())();
  expect((await challenge("ios", {...event, ha_user_hash: "f".repeat(64)})).status).toBe(403);
  expect((await challenge("ios", {...event, device_id: "djconnect-ios-MNOPQRSTUVWX"})).status).toBe(403);
  const other = await issueInstallToken(env.DB, {ha_install_id: installation});
  expect((await challenge("ios", event, other.token)).status).toBe(403);
  expect((await challenge("macos", {...event, device_id: "djconnect-macos-ABCDEFGHIJKL"})).status).toBe(403);
  expect((await challenge("watchos", {...event, device_id: "djconnect-watchos-ABCDEFGHIJKL"})).status).toBe(404);
  expect(fetcher).not.toHaveBeenCalled();
 });

 it.each([
  "UPDATE native_paired_transport_originals SET retired=1",
  "UPDATE install_tokens SET disabled=1",
  "UPDATE registrations SET categories_json='[]'",
  "UPDATE registrations SET moment_opt_in_at_ms=moment_opt_in_at_ms+1",
 ])("rechecks pairing, credential and channel together immediately before fetch: %s", async mutation => {
  await (await pair())();
  const proof = await consume();
  const mutate = vi.fn(async () => env.DB.prepare(mutation).run());
  const result = await post("moments/outbound/ios/dispatch", proof, credential.token, beforeFinalRead(mutate));
  expect(mutate).toHaveBeenCalledOnce();
  expect(await result.json()).toMatchObject({state:"unknown", provider_status:null});
  expect(fetcher).not.toHaveBeenCalled();
 });
});

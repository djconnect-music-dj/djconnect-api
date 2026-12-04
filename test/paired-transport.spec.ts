import { env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import pairedSchema from "../src/native-push/paired-transport.sql?raw";
import { base64Encode, base64Url, sha256Hex } from "../src/crypto";
import { issueInstallToken } from "../src/repositories/installTokens";
import { canonical } from "../src/surface-push/wire";
import { createPairedTransportEnrollment, pairedTransportPrefix, pairedTransportSigningBytes } from "../src/native-push/paired-transport";

const handler = createPairedTransportEnrollment(env.DB, () => true);
const signatureAlgorithm = {name: "ECDSA", hash: "SHA-256"};
let core: CryptoKeyPair;
let credential: Awaited<ReturnType<typeof issueInstallToken>>;
let original: Record<string, unknown>;

function post(action: string, value: unknown, token = credential.token) {
 return handler(new Request("https://api.djconnect.dev" + pairedTransportPrefix + action, {
  method: "POST", headers: {authorization: "Bearer " + token, "content-type": "application/json"}, body: canonical(value),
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
  for (const sql of [installSchema, pairedSchema]) {
   for (const statement of sql.replace(/^--.*$/gm, "").split(";").map(part => part.trim()).filter(Boolean))
    await env.DB.prepare(statement).run();
  }
 });
 beforeEach(async () => {
  await env.DB.batch([env.DB.prepare("DELETE FROM native_paired_transport_originals"), env.DB.prepare("DELETE FROM install_tokens")]);
  credential = await issueInstallToken(env.DB, {ha_install_id: "fixture-install"});
  core = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, true, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", core.publicKey);
  const fingerprint = new Uint8Array(await crypto.subtle.digest("SHA-256", spki)).toHex();
  original = {version: 1, operation_id: "fixture-operation", pairing_generation: "fixture-generation",
   pair_binding: "a".repeat(64), owner_binding: "b".repeat(64), device_binding: "c".repeat(64), core_key_thumbprint: fingerprint, client_type: "ios", apns_environment: "sandbox"};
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
   SET receipt_json=?,apple_key_sha256=?,evidence_expires_at_ms=?,challenge_expires_at_ms=?`)
   .bind(canonical(recorded), await sha256Hex(proof.apple_proof.key_id_b64), recorded.evidence_expires_at_ms, Date.now()-1).run();
  const recovered = await post("register", proof);
  expect(recovered.status).toBe(200);
  expect(await recovered.json()).toEqual(recorded);
  expect((await post("register", {...proof, apple_proof: {...proof.apple_proof, key_id_b64: btoa("1".repeat(32))}})).status).toBe(409);
  expect((await post("challenge", original)).status).toBe(409);
  await env.DB.prepare("UPDATE native_paired_transport_originals SET evidence_expires_at_ms=?").bind(Date.now()-1).run();
  expect((await post("register", proof)).status).toBe(409);
 });

 it("cannot restart an expired original", async () => {
  const challenge = await (await post("challenge", original)).json();
  await env.DB.prepare("UPDATE native_paired_transport_originals SET challenge_expires_at_ms=?")
   .bind(Date.now()-1).run();
  expect((await post("register", await signedRegister(challenge))).status).toBe(409);
  expect((await post("challenge", original)).status).toBe(409);
 });
});

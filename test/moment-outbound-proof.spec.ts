import { env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import producerSchema from "../migrations/0022_app_moment_producers.sql?raw";
import challengeSchema from "../src/watch-moment/outbound-proof.sql?raw";
import { base64Url, sha256Hex } from "../src/crypto";
import { issueInstallToken } from "../src/repositories/installTokens";
import { createMomentOutboundProofStore } from "../src/watch-moment/outbound-proof";
import { momentProducerTranscript } from "../src/watch-moment/producer-proof";
import { canonical, VERSION, type MomentEvent } from "../src/watch-moment/wire";

const installation = "fixture-ha";
const audience = "fixture-independent-producer";
const createSignal = () => new AbortController().signal;
const keys = { name: "ECDSA", namedCurve: "P-256" };
const algorithm = { name: "ECDSA", hash: "SHA-256" };
let producer: CryptoKeyPair;
let bearer: string;
let credentialId: string;
let at: number;
let event: MomentEvent;

async function install() {
 const credential = await issueInstallToken(env.DB, { ha_install_id: installation });
 await env.DB.prepare(`INSERT INTO app_moment_producers
  (installation,credential_id,audience,generation,expires_at_ms,core_public_spki,callback_origin,callback_signer_id)
  VALUES (?,?,?,1,?,?,?,?)`).bind(installation, credential.id, audience, Date.now()+60_000,
   base64Url(await crypto.subtle.exportKey("spki", producer.publicKey)), "https://ha.example.test", "fixture-signer").run();
 return credential;
}

describe("Outbound original Moment proof via registered producer WebCrypto and D1", () => {
 beforeAll(async () => {
  for (const sql of [installSchema, producerSchema, challengeSchema]) {
   for (const statement of sql.replace(/^--.*$/gm, "").split(";").map(part=>part.trim()).filter(Boolean))
    await env.DB.prepare(statement).run();
  }
 });
 beforeEach(async () => {
  await env.DB.batch(["app_moment_outbound_challenges", "app_moment_producers", "install_tokens"].map(
   table => env.DB.prepare(`DELETE FROM ${table}`)));
  at = Date.now();
  producer = await crypto.subtle.generateKey(keys, true, ["sign", "verify"]);
  const credential = await install();
  bearer = credential.token;
  credentialId = credential.id;
  event = { version: VERSION, event_type: "dj_moment_published", event_id: "fixture-event", ha_install_id: installation,
   ha_user_hash: "a".repeat(64), device_id: "djconnect-watchos-ABCDEFGHIJKL", session_id: "fixture-session",
   moment_id: "fixture-moment", created_at_ms: at, expires_at_ms: at+30_000, locale: "nl" };
 });
 const book = () => createMomentOutboundProofStore(env.DB, () => at);
 async function fixture(store=book(), key=producer.privateKey) {
  const challenge = await store.issue(bearer, { version:1, event }, createSignal());
  const signature = await crypto.subtle.sign(algorithm, key, momentProducerTranscript(challenge.audience,
   challenge.event_sha256, challenge.challenge, "send", challenge.deadline_ms));
  return {version:1,event,challenge:challenge.challenge,deadline_ms:challenge.deadline_ms,
   producer_generation:challenge.producer_generation,signature:base64Url(signature)};
 }

 it("spends only one exact authenticated challenge, including across requests and restart", async () => {
  const store=book(), request=await fixture(store);
  expect(request.deadline_ms-at).toBe(5000);
  await expect(store.issue(bearer, {version:1,event}, createSignal())).rejects.toThrow("moment_outbound_challenge_unavailable");
  const results=await Promise.allSettled([store.verify(bearer,request,createSignal()),book().verify(bearer,request,createSignal())]);
  expect(results.map(result=>result.status).sort()).toEqual(["fulfilled","rejected"]);
  const winner=results.find(result=>result.status==="fulfilled")!;
  await winner.value.requireCurrent();
  expect(winner.value.eventHash).toBe(await sha256Hex(canonical(event)));
  expect(await env.DB.prepare("SELECT nonce_sha256, consumed_at_ms FROM app_moment_outbound_challenges").first()).toEqual({
   nonce_sha256:await sha256Hex(request.challenge),consumed_at_ms:at});
  at+=5001;
  await expect(winner.value.requireCurrent()).rejects.toThrow("moment_outbound_proof");
  await expect(book().issue(bearer,{version:1,event},createSignal())).rejects.toThrow("moment_outbound_challenge_unavailable");
 });

 it("does not consume an operation for a changed recipient, wrong key or other valid same-install credential", async () => {
  const store=book(), request=await fixture(store), other=await install();
  await expect(store.verify(bearer,{...request,event:{...event,device_id:"djconnect-watchos-MNOPQRSTUVWX"}},createSignal())).rejects.toThrow("moment_outbound_proof");
  const attacker=await crypto.subtle.generateKey(keys,true,["sign","verify"]);
  const forged=await crypto.subtle.sign(algorithm,attacker.privateKey,momentProducerTranscript(audience,
   await sha256Hex(canonical(event)),request.challenge,"send",request.deadline_ms));
  await expect(store.verify(bearer,{...request,signature:base64Url(forged)},createSignal())).rejects.toThrow("moment_outbound_proof");
  await expect(store.verify(other.token,request,createSignal())).rejects.toThrow("moment_outbound_proof");
  await expect((await store.verify(bearer,request,createSignal())).requireCurrent()).resolves.toBeUndefined();
 });

 it.each(["withdrawn", "rotated", "disabled"])("rechecks the independent producer immediately before consumption and handoff: %s", async mode=>{
  const store=book(), request=await fixture(store);
  const consumed=await store.verify(bearer,request,createSignal());
  const next=await fixture(store).catch(error=>error);
  expect(next).toBeInstanceOf(Error);
  event={...event,event_id:"pending-other-event"};
  const pending=await fixture(store);
  const change=mode==="withdrawn"?"UPDATE app_moment_producers SET withdrawn=1 WHERE credential_id=?":
   mode==="rotated"?"UPDATE app_moment_producers SET generation=2 WHERE credential_id=?":"UPDATE install_tokens SET disabled=1 WHERE id=?";
  await env.DB.prepare(change).bind(credentialId).run();
  await expect(store.verify(bearer,pending,createSignal())).rejects.toThrow();
  await expect(consumed.requireCurrent()).rejects.toThrow("moment_outbound_proof");
 });
});

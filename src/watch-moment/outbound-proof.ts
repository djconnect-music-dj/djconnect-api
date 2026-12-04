import { base64Url, sha256Hex } from "../crypto";
import { findInstallTokenByBearer } from "../repositories/installTokens";
import { momentProducerTranscript } from "./producer-proof";
import { canonical, decodeEvent, need } from "./wire";

const MAX_WITNESS_MS = 5000;
const MAX_ROWS = 4096;
const MAX_INSTALL_ROWS = 64;
const signatureAlgorithm = { name: "ECDSA", hash: "SHA-256" };
const keyAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
const active = `SELECT 1 FROM app_moment_producers p JOIN install_tokens t
 ON t.id=p.credential_id AND t.ha_install_id=p.installation
 WHERE p.installation=? AND p.credential_id=? AND p.generation=? AND p.core_public_spki=?
 AND p.audience=? AND p.withdrawn=0 AND p.expires_at_ms>?
 AND p.expires_at_ms>CAST(unixepoch('subsec')*1000 AS INTEGER) AND t.token_hash=? AND t.disabled=0`;

interface Producer {
 installation: string;
 credential_id: string;
 generation: number;
 core_public_spki: string;
 audience: string;
 expires_at_ms: number;
}

function bytes(value: unknown, length: number): Uint8Array<ArrayBuffer> {
 need(typeof value === "string" && value.length === Math.ceil(length * 4 / 3) && /^[A-Za-z0-9_-]+$/.test(value),
  "moment_outbound_proof", 403);
 const raw = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), char => char.charCodeAt(0));
 need(raw.length === length && base64Url(raw.buffer) === value, "moment_outbound_proof", 403);
 return raw;
}

function closed(input: unknown, keys: readonly string[]): asserts input is Record<string, unknown> {
 need(input !== null && typeof input === "object" && !Array.isArray(input) &&
  (Object.getPrototypeOf(input) === Object.prototype || Object.getPrototypeOf(input) === null) &&
  Reflect.ownKeys(input).length === keys.length && keys.every(key => {
   const field = Object.getOwnPropertyDescriptor(input, key);
   return field?.enumerable && Object.hasOwn(field, "value");
  }), "moment_outbound_proof", 403);
}

/** Private proof rendezvous for an independently enrolled current producer.
 * This does not select an ingress, admit a Watch recipient, or send a notification. */
export function createMomentOutboundProofStore(db: D1Database, now: () => number = Date.now) {
 let last = 0;
 function time(signal: AbortSignal) {
  const at = now();
  need(!signal.aborted && Number.isSafeInteger(at) && at >= last, "moment_outbound_proof", 403);
  last = at;
  return at;
 }
 async function select(bearer: string, value: unknown, signal: AbortSignal) {
  need(/^djci_[A-Za-z0-9_-]{43}$/.test(bearer), "moment_install_auth", 401);
  const event = decodeEvent(value);
  const credential = await findInstallTokenByBearer(db, bearer);
  need(credential && credential.ha_install_id === event.ha_install_id, "moment_install_auth", 401);
  const producer = await db.prepare(`SELECT p.* FROM app_moment_producers p JOIN install_tokens t
   ON t.id=p.credential_id AND t.ha_install_id=p.installation
   WHERE p.installation=? AND p.credential_id=? AND p.withdrawn=0 AND p.expires_at_ms>?
   AND t.token_hash=? AND t.disabled=0`).bind(credential.ha_install_id, credential.id,
    time(signal), credential.token_hash).first<Producer>();
  need(producer && Number.isSafeInteger(producer.generation) && producer.generation > 0 &&
   /^[!-~]{1,160}$/.test(producer.audience), "moment_producer", 403);
  const spki = bytes(producer.core_public_spki, 91);
  const eventHash = await sha256Hex(canonical(event));
  const at = time(signal);
  need(event.created_at_ms <= at + MAX_WITNESS_MS && at < event.expires_at_ms && at < producer.expires_at_ms,
   "moment_expired", 409);
  const authority = () => [producer.installation, producer.credential_id, producer.generation,
   producer.core_public_spki, producer.audience, time(signal), credential.token_hash];
  return { producer, event, eventHash, spki, authority };
 }
 return Object.freeze({
  async issue(bearer: string, input: unknown, signal: AbortSignal) {
   closed(input, ["version", "event"]);
   need(input.version === 1, "moment_outbound_proof", 403);
   const { producer, event, eventHash, authority } = await select(bearer, input.event, signal);
   const challenge = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
   const nonceHash = await sha256Hex(challenge);
   const at = time(signal);
   const deadline = Math.min(at + MAX_WITNESS_MS, event.expires_at_ms, producer.expires_at_ms);
   need(at < deadline, "moment_expired", 409);
   const [, inserted] = await db.batch([
    db.prepare("DELETE FROM app_moment_outbound_challenges WHERE event_expires_at_ms<=?").bind(at),
    db.prepare(`INSERT OR IGNORE INTO app_moment_outbound_challenges
     (nonce_sha256,installation,credential_id,producer_generation,producer_spki,audience,event_sha256,deadline_ms,event_expires_at_ms)
     SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS(${active})
     AND (SELECT count(*) FROM app_moment_outbound_challenges)<?
     AND (SELECT count(*) FROM app_moment_outbound_challenges WHERE installation=? AND credential_id=?)<?`)
     .bind(nonceHash, producer.installation, producer.credential_id, producer.generation, producer.core_public_spki,
      producer.audience, eventHash, deadline, event.expires_at_ms, ...authority(), MAX_ROWS,
      producer.installation, producer.credential_id, MAX_INSTALL_ROWS),
   ]);
   need(inserted.meta.changes === 1 && time(signal) < deadline, "moment_outbound_challenge_unavailable", 409);
   return Object.freeze({ version: 1, event_sha256: eventHash, challenge, deadline_ms: deadline,
    producer_generation: producer.generation, audience: producer.audience });
  },
  async verify(bearer: string, input: unknown, signal: AbortSignal) {
   closed(input, ["version", "event", "challenge", "deadline_ms", "producer_generation", "signature"]);
   need(input.version === 1 && typeof input.challenge === "string" && typeof input.deadline_ms === "number" &&
    Number.isSafeInteger(input.deadline_ms), "moment_outbound_proof", 403);
   bytes(input.challenge, 32);
   const signature = bytes(input.signature, 64);
   const { producer, event, eventHash, spki, authority } = await select(bearer, input.event, signal);
   const deadline = input.deadline_ms;
   need(input.producer_generation === producer.generation && time(signal) < deadline && deadline <=
    Math.min(producer.expires_at_ms, event.expires_at_ms), "moment_outbound_proof", 403);
   const key = await crypto.subtle.importKey("spki", spki, keyAlgorithm, false, ["verify"]);
   const transcript = momentProducerTranscript(producer.audience, eventHash, input.challenge, "send", deadline);
   need(await crypto.subtle.verify(signatureAlgorithm, key, signature, transcript), "moment_outbound_proof", 403);
   const nonceHash = await sha256Hex(input.challenge);
   const at = time(signal);
   const scope = [nonceHash, producer.installation, producer.credential_id, producer.generation,
    producer.core_public_spki, producer.audience, eventHash, deadline];
   const exact = `nonce_sha256=? AND installation=? AND credential_id=? AND producer_generation=?
    AND producer_spki=? AND audience=? AND event_sha256=? AND deadline_ms=? AND deadline_ms>?
    AND deadline_ms>CAST(unixepoch('subsec')*1000 AS INTEGER)`;
   const result = await db.prepare(`UPDATE app_moment_outbound_challenges SET consumed_at_ms=?
    WHERE ${exact} AND consumed_at_ms IS NULL AND EXISTS(${active})`).bind(at, ...scope, at, ...authority()).run();
   need(result.meta.changes === 1 && time(signal) < deadline, "moment_outbound_proof", 403);
   return Object.freeze({ event, eventHash, deadline, producerGeneration: producer.generation,
    async requireCurrent() {
     const observed = time(signal);
     const row = await db.prepare(`SELECT 1 FROM app_moment_outbound_challenges
      WHERE ${exact} AND consumed_at_ms=? AND EXISTS(${active})`).bind(...scope, observed, at, ...authority()).first();
     need(row && time(signal) < deadline, "moment_outbound_proof", 403);
    },
   });
  },
 });
}

import { base64Url, sha256Hex } from "../crypto";
import {ordinaryMacPairedEligibilitySQL} from "../native-push/ordinary-mac-distribution";
import {pairedMobileReleaseEligibilitySQL} from "../host-wake-receiving/ordinary-distribution";
import { findInstallTokenByBearer } from "../repositories/installTokens";
import { momentProducerTranscript } from "./producer-proof";
import { momentOperationKey } from "./store";
import { canonical, decodeEvent, need } from "./wire";

const MAX_WITNESS_MS = 5000;
const MAX_ROWS = 4096;
const MAX_INSTALL_ROWS = 64;
const mobileAudience = "djconnect-moment-outbound-paired-transport";
const macAudience = "djconnect-moment-outbound-paired-transport-macos";
const id = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value);
const nowSQL = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const activePair = (catalog:string) => `EXISTS(SELECT 1 FROM native_paired_transport_originals p JOIN install_tokens t
 ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash AND t.disabled=0
 WHERE p.ha_install_id=? AND p.credential_id=? AND p.credential_hash=? AND p.operation_id=?
 AND p.pairing_generation=? AND p.core_public_spki=? AND p.original_json=? AND p.receipt_json=?
 AND p.retired=0 AND p.evidence_expires_at_ms=? AND p.evidence_expires_at_ms>${nowSQL}
 AND p.distribution_receipt_sha256=? AND ${catalog})`;

interface Producer {
 pairing_generation: string;
 core_public_spki: string;
 original_json: string;
 receipt_json: string;
 evidence_expires_at_ms: number;
 distribution_receipt_sha256: string;
}

function bytes(value: unknown, length: number, url = true): Uint8Array<ArrayBuffer> {
 need(typeof value === "string" && value.length === (url ? Math.ceil(length * 4 / 3) : Math.ceil(length / 3) * 4) &&
  (url ? /^[A-Za-z0-9_-]+$/ : /^[A-Za-z0-9+/]+={0,2}$/).test(value), "moment_outbound_proof", 403);
 const decoded = atob(value.replaceAll("-", "+").replaceAll("_", "/"));
 const raw = Uint8Array.from(decoded, char => char.charCodeAt(0));
 need(raw.length === length && (url ? base64Url(raw.buffer) : btoa(decoded)) === value, "moment_outbound_proof", 403);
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

/** An exact neutral native pairing can prove only that same owner and device.
 * Actual channel preference remains independently required at dispatch. */
export function createMomentOutboundProofStore(db: D1Database, now = Date.now, platform:"ios"|"macos"="ios",authority?:string) {
 const [catalog,AUDIENCE] = platform==="macos"
  ? [ordinaryMacPairedEligibilitySQL(authority),macAudience] : [pairedMobileReleaseEligibilitySQL(authority),mobileAudience];
 const active=activePair(catalog);
 let last = 0;
 function time(signal: AbortSignal) {
  const at = now();
  need(!signal.aborted && Number.isSafeInteger(at) && at >= last, "moment_outbound_proof", 403);
  last = at;
  return at;
 }
 async function select(bearer: string, value: unknown, operation: unknown, signal: AbortSignal) {
  need(/^djci_[A-Za-z0-9_-]{43}$/.test(bearer), "moment_install_auth", 401);
  need(id(operation), "moment_outbound_proof", 403);
  const event = decodeEvent(value);
  need((platform==="macos" ? /^djconnect-macos-[A-Za-z0-9]{12}$/ : /^djconnect-ios-[A-Za-z0-9]{12}$/).test(event.device_id), "moment_recipient", 403);
  const credential = await findInstallTokenByBearer(db, bearer);
  need(credential && credential.ha_install_id === event.ha_install_id, "moment_install_auth", 401);
  const principal = [credential.ha_install_id, credential.id, credential.token_hash, operation];
  const producer = await db.prepare(`SELECT p.pairing_generation,p.core_public_spki,p.original_json,p.receipt_json,
   p.evidence_expires_at_ms,p.distribution_receipt_sha256
   FROM native_paired_transport_originals p JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id
   AND t.token_hash=p.credential_hash AND t.disabled=0 WHERE p.ha_install_id=? AND p.credential_id=? AND p.credential_hash=?
   AND p.operation_id=? AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.evidence_expires_at_ms>${nowSQL}
   AND ${catalog}`)
   .bind(...principal).first<Producer>();
  need(producer && id(producer.pairing_generation), "moment_producer", 403);
  const original = JSON.parse(producer.original_json);
  const receipt = JSON.parse(producer.receipt_json);
  const environment = original.apns_environment;
  need(original.client_type === platform && (environment === "sandbox" || platform==="ios" && environment === "production") &&
   receipt.version === 1 && receipt.state === "registered" && receipt.audience === "djconnect-installation-paired-transport" &&
   receipt.operation_id === operation &&
   receipt.ha_install_id === credential.ha_install_id && receipt.install_credential_id === credential.id &&
   receipt.pairing_generation === producer.pairing_generation && receipt.core_key_thumbprint === original.core_key_thumbprint &&
   receipt.client_type === platform && receipt.apns_environment === environment &&
   receipt.evidence_expires_at_ms === producer.evidence_expires_at_ms, "moment_producer", 403);
  const [eventHash, owner, device] = await Promise.all([
   sha256Hex(canonical(event)),
   sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-OWNER-V1", event.ha_install_id, event.ha_user_hash])),
   sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-DEVICE-V1", event.ha_install_id, platform, event.device_id])),
  ]);
  need(original.owner_binding === owner && original.device_binding === device, "moment_recipient", 403);
  const spki = bytes(producer.core_public_spki, 91, false);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spki));
  need(Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("") === original.core_key_thumbprint, "moment_producer", 403);
  const at = time(signal);
  need(event.created_at_ms <= at + MAX_WITNESS_MS && at < event.expires_at_ms && at < producer.evidence_expires_at_ms,
   "moment_expired", 409);
  const authority = [...principal, producer.pairing_generation, producer.core_public_spki, producer.original_json,
   producer.receipt_json, producer.evidence_expires_at_ms, producer.distribution_receipt_sha256];
  return {credential, producer, event, eventHash, spki, authority, operation, environment};
 }
 return Object.freeze({
  async issue(bearer: string, input: unknown, signal: AbortSignal) {
   closed(input, ["version", "event", "transport_operation_id"]);
   need(input.version === 1, "moment_outbound_proof", 403);
   const {credential, producer, event, eventHash, authority, operation} = await select(bearer, input.event, input.transport_operation_id, signal);
   const challenge = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
   const [nonceHash, operationKey] = await Promise.all([sha256Hex(challenge), momentOperationKey(event)]);
   const at = time(signal);
   const deadline = Math.min(at + MAX_WITNESS_MS, event.expires_at_ms, producer.evidence_expires_at_ms);
   need(at < deadline, "moment_expired", 409);
   // The original challenge stays one-use. Rotate it only after the
   // exact prior provider rejection has entered the due retry state.
   const [, inserted] = await db.batch([
    db.prepare(`DELETE FROM app_moment_outbound_challenges WHERE event_expires_at_ms<=${nowSQL}`),
    db.prepare(`INSERT INTO app_moment_outbound_challenges
     (nonce_sha256,installation,credential_id,transport_operation_id,pairing_generation,event_sha256,deadline_ms,event_expires_at_ms)
     SELECT ?,?,?,?,?,?,?,? WHERE ${active} AND ?>${nowSQL}
     AND (EXISTS(SELECT 1 FROM app_moment_outbound_challenges WHERE installation=? AND credential_id=? AND event_sha256=?)
      OR ((SELECT count(*) FROM app_moment_outbound_challenges)<?
      AND (SELECT count(*) FROM app_moment_outbound_challenges WHERE installation=? AND credential_id=?)<?))
     ON CONFLICT(installation,credential_id,event_sha256) DO UPDATE SET
      nonce_sha256=excluded.nonce_sha256,deadline_ms=excluded.deadline_ms,consumed_at_ms=NULL
     WHERE app_moment_outbound_challenges.transport_operation_id=excluded.transport_operation_id
      AND app_moment_outbound_challenges.pairing_generation=excluded.pairing_generation
      AND app_moment_outbound_challenges.event_expires_at_ms=excluded.event_expires_at_ms
      AND EXISTS(SELECT 1 FROM watch_moment_operations m WHERE m.operation_key=? AND m.request_hash=excluded.event_sha256
       AND m.state='retryable' AND (m.provider_status=429 OR m.provider_status BETWEEN 500 AND 599)
       AND m.attempts<3 AND m.next_attempt_ms<=${nowSQL} AND m.expires_at_ms>${nowSQL}
       AND (app_moment_outbound_challenges.consumed_at_ms<m.next_attempt_ms
        OR (app_moment_outbound_challenges.consumed_at_ms IS NULL AND app_moment_outbound_challenges.deadline_ms<=${nowSQL})))`)
     .bind(nonceHash, credential.ha_install_id, credential.id, operation, producer.pairing_generation,
      eventHash, deadline, event.expires_at_ms, ...authority, deadline, credential.ha_install_id, credential.id, eventHash,
      MAX_ROWS, credential.ha_install_id, credential.id, MAX_INSTALL_ROWS, operationKey),
   ]);
   need(inserted.meta.changes === 1 && time(signal) < deadline, "moment_outbound_challenge_unavailable", 409);
   return Object.freeze({version: 1, event_sha256: eventHash, challenge, deadline_ms: deadline,
    pairing_generation: producer.pairing_generation, transport_operation_id: operation, audience: AUDIENCE});
  },
  async verify(bearer: string, input: unknown, signal: AbortSignal) {
   closed(input, ["version", "event", "transport_operation_id", "challenge", "deadline_ms", "pairing_generation", "signature"]);
   need(input.version === 1 && typeof input.challenge === "string" && typeof input.deadline_ms === "number" &&
    Number.isSafeInteger(input.deadline_ms), "moment_outbound_proof", 403);
   bytes(input.challenge, 32);
   const signature = bytes(input.signature, 64);
   const {credential, producer, event, eventHash, spki, authority, operation, environment} = await select(bearer, input.event, input.transport_operation_id, signal);
   const deadline = input.deadline_ms;
   need(input.pairing_generation === producer.pairing_generation && time(signal) < deadline && deadline <=
    Math.min(producer.evidence_expires_at_ms, event.expires_at_ms), "moment_outbound_proof", 403);
   const key = await crypto.subtle.importKey("spki", spki, {name: "ECDSA", namedCurve: "P-256"}, false, ["verify"]);
   const transcript = momentProducerTranscript(AUDIENCE, eventHash, input.challenge, "send", deadline);
   need(await crypto.subtle.verify({name: "ECDSA", hash: "SHA-256"}, key, signature, transcript), "moment_outbound_proof", 403);
   const nonceHash = await sha256Hex(input.challenge);
   const at = time(signal);
   const scope = [nonceHash, credential.ha_install_id, credential.id, operation, producer.pairing_generation, eventHash, deadline];
   const exact = `nonce_sha256=? AND installation=? AND credential_id=? AND transport_operation_id=? AND pairing_generation=?
    AND event_sha256=? AND deadline_ms=? AND deadline_ms>${nowSQL}`;
   const result = await db.prepare(`UPDATE app_moment_outbound_challenges SET consumed_at_ms=?
    WHERE ${exact} AND consumed_at_ms IS NULL AND ${active}`).bind(at, ...scope, ...authority).run();
   need(result.meta.changes === 1 && time(signal) < deadline, "moment_outbound_proof", 403);
   const dispatchFence = Object.freeze({sql: `${active} AND EXISTS(SELECT 1 FROM app_moment_outbound_challenges
    WHERE ${exact} AND consumed_at_ms=?)`, values: Object.freeze([...authority, ...scope, at])});
   const alertProducer=Object.freeze({credentialId:credential.id,transportOperationId:operation,
    pairingGeneration:producer.pairing_generation,profileBinding:event.ha_user_hash});
   return Object.freeze({event, eventHash, deadline, environment, dispatchFence, alertProducer,
    assertCurrent() { need(time(signal) < deadline, "moment_outbound_proof", 403); },
    async requireCurrent() {
     const row = await db.prepare(`SELECT 1 WHERE ${dispatchFence.sql}`).bind(...dispatchFence.values).first();
     need(row && time(signal) < deadline, "moment_outbound_proof", 403);
    },
   });
  },
 });
}

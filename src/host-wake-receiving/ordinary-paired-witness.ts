import { base64Url, sha256Hex } from "../crypto";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { authenticateInstallation } from "../native-push/installation-publisher";
import { widgetInstallationTarget } from "../native-push/installation-policy";
import { bytes, closed, hex, id } from "../surface-push/issuer-wire";
import { canonical, need, SurfaceError } from "../surface-push/wire";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
import { isAppleBuildAtLeast } from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import { verifyNativeAssertionCrypto } from "../../coordinator/host-app-wake-receiving/native-assertion-crypto";
import type { InstallTokenRecord } from "../types";

export const ordinaryHostWakeWitnessPrefix = "/v1/push/host-app-wake/enrollment/ordinary/";
const confirmPath = ordinaryHostWakeWitnessPrefix + "confirm";
const origin = "https://api.djconnect.dev";
const headers = {"cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff"};
const audience = "djconnect-host-wake-ordinary-consent";
const unavailable = "host_wake_ordinary_witness_unavailable";
const nowSQL = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const originalFields = ["version", "transport_operation_id", "operation_id", "platform", "apns_environment",
 "consent_generation", "session_binding_sha256", "original_authorize_request_sha256", "role_core_key_thumbprint", "issued_at_ms", "expires_at_ms"] as const;

interface Pair {
 original_json: string;
 receipt_json: string;
 core_public_spki: string;
 apple_key_sha256: string;
 pairing_generation: string;
 evidence_expires_at_ms: number;
}
interface Original {
 version: 1;
 transport_operation_id: string;
 operation_id: string;
 platform: "ios" | "ipados";
 apns_environment: "sandbox" | "production";
 consent_generation: string;
 session_binding_sha256: string;
 original_authorize_request_sha256: string;
 role_core_key_thumbprint: string;
 issued_at_ms: number;
 expires_at_ms: number;
}
interface Witness {
 original_json: string;
 challenge_json: string;
 consent_generation: string;
 expires_at_ms: number;
 state: string;
}
const pairFields = ["original_json", "receipt_json", "core_public_spki", "apple_key_sha256", "pairing_generation", "evidence_expires_at_ms"] as const;
const exactPair = `EXISTS(SELECT 1 FROM native_paired_transport_originals p JOIN install_tokens t
 ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash AND t.disabled=0
 WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=? AND p.retired=0
  AND p.evidence_expires_at_ms>${nowSQL} AND ${pairFields.map(field => `p.${field}=?`).join(" AND ")})`;
const roleScope = "credential_id=? AND credential_hash=? AND ha_install_id=? AND transport_operation_id=? AND pairing_generation=? AND state='verified'";
const unwithdrawn = `NOT EXISTS(SELECT 1 FROM host_wake_ordinary_withdrawals WHERE credential_id=?
 AND transport_operation_id=? AND consent_generation=? AND expires_at_ms>${nowSQL})`;

export function ordinaryHostWakeSigningBytes(challenge: unknown, original: unknown): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-HOST-WAKE-ORDINARY-CONSENT-V1", "POST", confirmPath, challenge, original,
 ])));
}

export function ordinaryHostWakeFirstRolePossessionBytes(challenge: unknown, original: unknown): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-HOST-WAKE-ORDINARY-FIRST-ROLE-POSSESSION-V1", "POST", confirmPath, challenge, original,
 ])));
}

function decodeOriginal(input: unknown, at: number): Original {
 closed(input, originalFields);
 need(input.version === 1 && (input.platform === "ios" || input.platform === "ipados") &&
  (input.apns_environment === "sandbox" || input.apns_environment === "production"));
 id(input.transport_operation_id); id(input.operation_id); id(input.consent_generation);
 hex(input.session_binding_sha256); hex(input.original_authorize_request_sha256); hex(input.role_core_key_thumbprint);
 const start = input.issued_at_ms, end = input.expires_at_ms;
 need(typeof start === "number" && typeof end === "number" && Number.isSafeInteger(start) && Number.isSafeInteger(end) &&
  start > at-15_000 && start <= at+1000 && end > at && end > start && end <= start+15_000, unavailable, 503);
 return Object.freeze({...input}) as unknown as Original;
}

function standard(value: unknown, maximum: number): Uint8Array<ArrayBuffer> {
 need(typeof value === "string" && value.length <= Math.ceil(maximum/3)*4);
 let result: string;
 try { result = atob(value); } catch { throw new SurfaceError(400, "invalid_request"); }
 need(result.length > 0 && result.length <= maximum && btoa(result) === value);
 return Uint8Array.from(result, c => c.charCodeAt(0));
}

const principal = (credential: InstallTokenRecord, operation: string) =>
 [credential.id, credential.token_hash, credential.ha_install_id, operation];

async function selectPair(db: D1Database, credential: InstallTokenRecord, operation: string, window: RequestWindow) {
 const base = principal(credential, operation);
 const pair = await window.run(() => db.prepare(`SELECT ${pairFields.map(field => `p.${field}`).join(",")}
  FROM native_paired_transport_originals p JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id
  AND t.token_hash=p.credential_hash AND t.disabled=0 WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=?
  AND p.operation_id=? AND p.retired=0 AND p.distribution_receipt_sha256 IS NOT NULL AND p.evidence_expires_at_ms>${nowSQL} AND p.receipt_json IS NOT NULL`)
  .bind(...base).first<Pair>());
 need(pair && window.check() < pair.evidence_expires_at_ms, unavailable, 503);
 const original = JSON.parse(pair.original_json), receipt = JSON.parse(pair.receipt_json);
 need(receipt.version === 1 && receipt.state === "registered" && receipt.operation_id === operation &&
  receipt.ha_install_id === credential.ha_install_id && receipt.install_credential_id === credential.id &&
  receipt.audience === "djconnect-installation-paired-transport" && receipt.pairing_generation === pair.pairing_generation &&
  original.pairing_generation === pair.pairing_generation && receipt.evidence_expires_at_ms === pair.evidence_expires_at_ms &&
  receipt.client_type === "ios" && original.client_type === "ios" && receipt.apns_environment === original.apns_environment &&
  receipt.core_key_thumbprint === original.core_key_thumbprint && /^[a-f0-9]{64}$/.test(pair.apple_key_sha256), unavailable, 503);
 const spki = standard(pair.core_public_spki, 91);
 const fingerprint = new Uint8Array(await window.run(() => crypto.subtle.digest("SHA-256", spki)));
 need(spki.length === 91 && Array.from(fingerprint, byte => byte.toString(16).padStart(2,"0")).join("") === original.core_key_thumbprint,
  unavailable, 503);
 const paired = pairFields.map(field => pair[field]);
 const values = [...base, ...paired];
 const pairHash = await window.run(() => sha256Hex(canonical(["DJC-HOST-WAKE-ORDINARY-PAIRED-TRANSPORT-V1",
  credential.id, credential.ha_install_id, operation, ...paired])));
 return {pair, receipt, values, spki, pairHash};
}

/** Internal readback for the future ordinary issuer, not readiness or a grant.
 * Rechecks the exact signed original and only the latest verified assertion. */
export async function resolveOrdinaryHostWakeWitness(db: D1Database, request: Request,
 originalInput: unknown, current: () => boolean, now = Date.now) {
 const window = new RequestWindow(now, request.signal);
 try {
  const live = () => current() && !window.signal.aborted;
  const credential = await authenticateInstallation(request, db, live);
  const original = decodeOriginal(originalInput, window.check());
  const {pair, receipt, values, pairHash} = await selectPair(db, credential, original.transport_operation_id, window);
  need(receipt.apns_environment === original.apns_environment && receipt.core_key_thumbprint !== original.role_core_key_thumbprint, unavailable, 503);
  const row = await window.run(() => db.prepare(`SELECT w.expires_at_ms,w.assertion_counter,w.asserted_bundle_version,w.role_core_public_key_spki_b64 FROM host_wake_ordinary_witnesses w
   JOIN host_wake_ordinary_counters c ON c.apple_key_sha256=? AND c.counter=w.assertion_counter AND c.claim_id=w.claim_id
   WHERE w.credential_id=? AND w.transport_operation_id=? AND w.operation_id=? AND w.original_json=? AND w.paired_transport_sha256=?
   AND w.state='verified' AND w.expires_at_ms>${nowSQL} AND ${exactPair} AND ${unwithdrawn}
   AND NOT EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${roleScope}
    AND (role_core_public_key_spki_b64 IS NULL OR role_core_public_key_spki_b64<>w.role_core_public_key_spki_b64))`)
   .bind(pair.apple_key_sha256, credential.id, original.transport_operation_id, original.operation_id, canonical(original), pairHash,
    ...values, credential.id, original.transport_operation_id, original.consent_generation,
    credential.id,credential.token_hash,credential.ha_install_id,original.transport_operation_id,pair.pairing_generation)
   .first<{expires_at_ms:number;assertion_counter:number;asserted_bundle_version:string;role_core_public_key_spki_b64:string}>());
  need(row && typeof row.role_core_public_key_spki_b64 === "string" && live() && window.check() < row.expires_at_ms, unavailable, 503);
  return Object.freeze({original, expiresAt: row.expires_at_ms, credentialID: credential.id, installationID: credential.ha_install_id,
   pairedEvidenceExpiresAt: pair.evidence_expires_at_ms,
   pairingGeneration: pair.pairing_generation, assertionCounter: row.assertion_counter, scopeDigest: pairHash,
   assertedBundleVersion: row.asserted_bundle_version, roleCoreSPKI: row.role_core_public_key_spki_b64});
 } finally { window.close(); }
}

/** An independently signed ordinary session/consent witness. The verified row
 * cannot itself issue a native role, native challenge, push or ready response. */
export function createOrdinaryHostWakeWitnessHttp(db: D1Database, current: () => boolean, now = Date.now) {
 return async (request: Request): Promise<Response | undefined> => {
  const path = new URL(request.url).pathname;
  if (!path.startsWith(ordinaryHostWakeWitnessPrefix)) return undefined;
  const action = path.slice(ordinaryHostWakeWitnessPrefix.length);
  let window: RequestWindow | undefined;
  let claimed: {values: string[]; claim: string} | undefined;
  try {
   need(request.method === "POST" && (action === "challenge" || action === "confirm" || action === "withdraw") &&
    request.url === origin + path && !request.headers.has("origin") && !request.headers.has("cookie"), "host_wake_receiving_route", 404);
   const w = new RequestWindow(now, request.signal);
   window = w;
   const live = () => current() && !w.signal.aborted;
   const credential = await authenticateInstallation(request, db, live);
   const input = await w.run(() => readFirstKeyBody(request, 4096, true));
   const includesFirstPossession = input!==null && typeof input==="object" && Object.hasOwn(input,"neutral_core_signature_b64url");
   closed(input, action === "challenge" ? originalFields : action === "withdraw" ?
    ["version", "transport_operation_id", "consent_generation"] :
    ["version", "transport_operation_id", "operation_id", "role_core_public_key_spki_b64", "core_signature_b64url", "apple_proof",
     ...(includesFirstPossession ? ["neutral_core_signature_b64url"] : [])]);
   need(input.version === 1 && live());
   id(input.transport_operation_id);
   const operation = input.transport_operation_id;
   const {pair, receipt, values, spki:pairedSPKI, pairHash} = await selectPair(db, credential, operation, w);
   const identity = [credential.id, operation];
   if (action === "withdraw") {
    id(input.consent_generation);
    const generation = input.consent_generation;
    await w.run(() => db.batch([
     db.prepare(`DELETE FROM host_wake_ordinary_withdrawals WHERE expires_at_ms<=${nowSQL}`),
     db.prepare(`INSERT INTO host_wake_ordinary_withdrawals(credential_id,transport_operation_id,consent_generation,expires_at_ms)
      SELECT ?,?,?,? WHERE ${exactPair} AND ((SELECT count(*) FROM host_wake_ordinary_withdrawals WHERE credential_id=?)<64
      OR EXISTS(SELECT 1 FROM host_wake_ordinary_withdrawals WHERE credential_id=? AND transport_operation_id=? AND consent_generation=?))
      ON CONFLICT(credential_id,transport_operation_id,consent_generation) DO NOTHING`)
      .bind(...identity, generation, pair.evidence_expires_at_ms, ...values, credential.id, ...identity, generation),
     db.prepare(`UPDATE host_wake_ordinary_witnesses SET state='retired' WHERE credential_id=? AND transport_operation_id=?
      AND consent_generation=? AND ${exactPair}`).bind(...identity, generation, ...values),
    ]));
    const retired = await w.run(() => db.prepare(`SELECT 1 WHERE ${exactPair} AND NOT (${unwithdrawn})`)
     .bind(...values, ...identity, generation).first());
    need(retired && live(), unavailable, 503);
    return Response.json({version: 1, state: "withdrawn"}, {headers});
   }
   id(input.operation_id);
   const keys = [...identity, input.operation_id];
   const keySQL = "credential_id=? AND transport_operation_id=? AND operation_id=?";
   const roleIdentity = [credential.id,credential.token_hash,credential.ha_install_id,operation,pair.pairing_generation];
   const enrolled = await w.run(()=>db.prepare(`SELECT role_core_public_key_spki_b64 FROM ordinary_host_wake_role_jobs WHERE ${roleScope}`)
    .bind(...roleIdentity).first<{role_core_public_key_spki_b64:string}>());
   const roleGuard = enrolled ? `EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${roleScope} AND role_core_public_key_spki_b64=?)` :
    `NOT EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${roleScope})`;
   const roleValues = enrolled ? [...roleIdentity,enrolled.role_core_public_key_spki_b64] : roleIdentity;
   if (action === "challenge") {
    const original = decodeOriginal(input, w.check());
    need(receipt.apns_environment === original.apns_environment && receipt.core_key_thumbprint !== original.role_core_key_thumbprint, unavailable, 503);
    if (enrolled) {
     const key = new Uint8Array(await w.run(()=>crypto.subtle.digest("SHA-256",standard(enrolled.role_core_public_key_spki_b64,91))));
     const fingerprint = Array.from(key,byte=>byte.toString(16).padStart(2,"0")).join("");
     need(fingerprint===original.role_core_key_thumbprint, unavailable,503);
    }
    const end = Math.min(w.check()+5000, original.expires_at_ms, pair.evidence_expires_at_ms);
    const challenge = canonical({version: 1, audience, first_role: !enrolled, transport_operation_id: operation, operation_id: original.operation_id,
     install_credential_id: credential.id, ha_install_id: credential.ha_install_id, pairing_generation: pair.pairing_generation,
     paired_transport_sha256: pairHash, challenge_id: crypto.randomUUID(), challenge_nonce: base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer), expires_at_ms: end});
    const generation = [...identity, original.consent_generation];
    await w.run(() => db.batch([
     db.prepare(`DELETE FROM host_wake_ordinary_witnesses WHERE original_expires_at_ms<=${nowSQL}`),
     db.prepare(`INSERT INTO host_wake_ordinary_witnesses(credential_id,transport_operation_id,operation_id,consent_generation,
      paired_transport_sha256,original_json,challenge_json,expires_at_ms,original_expires_at_ms,state) SELECT ?,?,?,?,?,?,?,?,?,'pending'
      WHERE ${exactPair} AND ${unwithdrawn} AND ?>${nowSQL} AND ${roleGuard}
      AND (SELECT count(*) FROM host_wake_ordinary_witnesses WHERE credential_id=?)<8
      ON CONFLICT(credential_id,transport_operation_id,operation_id) DO NOTHING`)
      .bind(...keys, original.consent_generation, pairHash, canonical(original), challenge, end, original.expires_at_ms,
       ...values, ...generation, end,...roleValues, credential.id),
    ]));
    const saved = await w.run(() => db.prepare(`SELECT original_json,challenge_json,expires_at_ms FROM host_wake_ordinary_witnesses
     WHERE ${keySQL} AND paired_transport_sha256=? AND state='pending' AND expires_at_ms>${nowSQL} AND ${exactPair} AND ${unwithdrawn}`)
     .bind(...keys, pairHash, ...values, ...generation).first<Witness>());
    need(saved?.original_json === canonical(original) && JSON.parse(saved.challenge_json).first_role===!enrolled &&
     live() && w.check() < saved.expires_at_ms, unavailable, 503);
    return Response.json(JSON.parse(saved.challenge_json), {headers});
   }
   const stored = await w.run(() => db.prepare(`SELECT * FROM host_wake_ordinary_witnesses WHERE ${keySQL} AND paired_transport_sha256=? AND state='pending'
    AND expires_at_ms>${nowSQL} AND ${exactPair}`).bind(...keys, pairHash, ...values).first<Witness>());
   need(stored && live(), unavailable, 503);
   const original = decodeOriginal(JSON.parse(stored.original_json), w.check());
   const generation = [...identity, original.consent_generation];
   const challenge = JSON.parse(stored.challenge_json);
   need(challenge.first_role===!enrolled && challenge.first_role===includesFirstPossession &&
    (!enrolled || enrolled.role_core_public_key_spki_b64===input.role_core_public_key_spki_b64),
    "host_wake_native_proof_rejected",403);
   if (challenge.first_role) {
    need(typeof input.neutral_core_signature_b64url==="string","host_wake_native_proof_rejected",403);
    const key=await w.run(()=>crypto.subtle.importKey("spki",pairedSPKI,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
    const signature=bytes(input.neutral_core_signature_b64url,64);
    need(await w.run(()=>crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,
     ordinaryHostWakeFirstRolePossessionBytes(challenge,original))),"host_wake_native_proof_rejected",403);
   }
   const transcript = ordinaryHostWakeSigningBytes(challenge, original);
   const proof = input.apple_proof;
   closed(proof, ["key_id_b64", "public_key_spki_b64", "assertion_b64", "bundle_version"]);
   const policy = widgetInstallationTarget("ios", original.apns_environment)?.apple;
   const build = proof.bundle_version;
   need(policy && typeof build === "string" && isAppleBuildAtLeast(build, policy.minimum_bundle_version),
    "host_wake_native_proof_rejected", 403);
   need(receipt.apns_environment === original.apns_environment && typeof proof.key_id_b64 === "string" && standard(proof.key_id_b64,32).length === 32 &&
    typeof proof.public_key_spki_b64 === "string" && standard(proof.public_key_spki_b64,91).length === 91 &&
    typeof input.core_signature_b64url === "string" && await w.run(() => sha256Hex(String(proof.key_id_b64))) === pair.apple_key_sha256,
   "host_wake_native_proof_rejected", 403);
   need(typeof input.role_core_public_key_spki_b64 === "string" && input.role_core_public_key_spki_b64 !== pair.core_public_spki,
    "host_wake_native_proof_rejected",403);
   const roleSPKI = standard(input.role_core_public_key_spki_b64,91);
   const roleHash = new Uint8Array(await w.run(() => crypto.subtle.digest("SHA-256",roleSPKI)));
   need(roleSPKI.length === 91 && Array.from(roleHash,byte => byte.toString(16).padStart(2,"0")).join("") === original.role_core_key_thumbprint,
    "host_wake_native_proof_rejected",403);
   const key = await w.run(() => crypto.subtle.importKey("spki",roleSPKI,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
   const coreSig = bytes(input.core_signature_b64url,64);
   need(await w.run(() => crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,coreSig,transcript)), "host_wake_native_proof_rejected", 403);
   const claim = crypto.randomUUID();
   const won = await w.run(() => db.prepare(`UPDATE host_wake_ordinary_witnesses SET state='verifying',claim_id=?
    WHERE ${keySQL} AND paired_transport_sha256=? AND state='pending' AND expires_at_ms>${nowSQL} AND ${exactPair} AND ${unwithdrawn} AND ${roleGuard}`)
    .bind(claim,...keys,pairHash,...values,...generation,...roleValues).run());
   need(won.meta.changes === 1 && live(), unavailable, 503);
   claimed = {values:keys, claim};
   const before = await w.run(() => db.prepare("SELECT counter FROM host_wake_ordinary_counters WHERE apple_key_sha256=?")
    .bind(pair.apple_key_sha256).first<{counter:number}>());
   const stageSignal = AbortSignal.timeout(Math.max(1, stored.expires_at_ms-w.check()));
   const stage = new RequestWindow(now, AbortSignal.any([w.signal, stageSignal]));
   let counter: number | null;
   try {
    counter = await verifyNativeAssertionCrypto(standard(proof.assertion_b64,2048),transcript,
     {public_key_spki_b64:proof.public_key_spki_b64,native_key_id_b64:proof.key_id_b64,counter:before?.counter??0},
     {profile:"host_wake_apple_assertion_properties_v2",app_identifier:policy.app_identifier,bundle_version:build,
      launch_validation_category_b64:policy.launch_validation_category_b64},stage);
   } finally { stage.close(); }
   need(counter !== null && live() && w.check() < stored.expires_at_ms, "host_wake_native_proof_rejected", 403);
   const own = `EXISTS(SELECT 1 FROM host_wake_ordinary_witnesses WHERE ${keySQL} AND paired_transport_sha256=? AND claim_id=? AND state='verifying' AND expires_at_ms>${nowSQL})`;
   const writeValues = [...values,...generation];
   const verifiedUntil = Math.min(original.expires_at_ms,pair.evidence_expires_at_ms);
   const [, saved] = await w.run(() => db.batch([
    db.prepare(`INSERT INTO host_wake_ordinary_counters(apple_key_sha256,counter,expires_at_ms,claim_id)
     SELECT ?,?,?,? WHERE ${exactPair} AND ${unwithdrawn} AND ${roleGuard} AND ${own}
     ON CONFLICT(apple_key_sha256) DO UPDATE SET counter=excluded.counter,claim_id=excluded.claim_id,expires_at_ms=excluded.expires_at_ms
     WHERE counter=? AND counter<excluded.counter AND excluded.expires_at_ms>${nowSQL}`)
     .bind(pair.apple_key_sha256,counter,pair.evidence_expires_at_ms,claim,...writeValues,...roleValues,...keys,pairHash,claim,before?.counter??0),
    db.prepare(`UPDATE host_wake_ordinary_witnesses SET state='verified',assertion_counter=?,asserted_bundle_version=?,role_core_public_key_spki_b64=?,expires_at_ms=? WHERE ${keySQL}
     AND paired_transport_sha256=? AND claim_id=? AND state='verifying' AND expires_at_ms>${nowSQL} AND ${exactPair} AND ${unwithdrawn} AND ${roleGuard}
     AND EXISTS(SELECT 1 FROM host_wake_ordinary_counters WHERE apple_key_sha256=? AND counter=? AND claim_id=?)`)
     .bind(counter,build,input.role_core_public_key_spki_b64,verifiedUntil,...keys,pairHash,claim,...writeValues,...roleValues,pair.apple_key_sha256,counter,claim),
   ]));
   need(saved.meta.changes === 1 && live() && w.check() < verifiedUntil, unavailable, 503);
   return Response.json({version:1,state:"verified",operation_id:original.operation_id,expires_at_ms:verifiedUntil}, {headers});
  } catch (error) {
   if (claimed) await db.prepare(`UPDATE host_wake_ordinary_witnesses SET state='unknown' WHERE credential_id=?
    AND transport_operation_id=? AND operation_id=? AND claim_id=? AND state='verifying'`).bind(...claimed.values,claimed.claim).run().catch(() => {});
   return Response.json({error: error instanceof SurfaceError ? error.code : unavailable},
    {status:error instanceof SurfaceError ? error.status : 503,headers});
  } finally { window?.close(); }
 };
}

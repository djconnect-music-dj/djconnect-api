import {selectWakeDistribution,currentDistribution} from "./ordinary-cover-distribution";
import { base64Url, sha256Hex } from "../crypto";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { widgetInstallationTarget } from "../native-push/installation-policy";
import { authenticateInstallation } from "../native-push/installation-publisher";
import { bytes, closed } from "../surface-push/issuer-wire";
import { canonical, need, SurfaceError } from "../surface-push/wire";
import { verifyNativeAssertionCrypto } from "../../coordinator/host-app-wake-receiving/native-assertion-crypto";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
import { decodeOrdinaryOriginChallenge, decodeOrdinaryOriginOriginal, ordinaryOriginAudience, ordinaryOriginSigningBytes } from "./ordinary-origin-wire";
import { ordinaryHostWakeWitnessPrefix, resolveOrdinaryHostWakeWitness } from "./ordinary-paired-witness";

export const ordinaryOriginPrefix = ordinaryHostWakeWitnessPrefix + "origin/";
const origin = "https://api.djconnect.dev";
const unavailable = "host_wake_ordinary_origin_unavailable";
const headers = {"cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff"};
const sqlNow = "CAST(unixepoch('subsec')*1000 AS INTEGER)";

interface Authority {
 apple_key_sha256: string;
 role_core_public_key_spki_b64: string;
 evidence_expires_at_ms: number;
 native_evidence_expires_at_ms: number;
 original_json: string;
 receipt_json: string;
 core_public_spki: string;
 role_challenge_json: string;
}

function standardBase64(value: unknown, maximum: number): Uint8Array<ArrayBuffer> {
 need(typeof value === "string" && value.length <= Math.ceil(maximum / 3) * 4);
 let raw: string;
 try { raw = atob(value); }
 catch { throw new SurfaceError(400, "invalid_request"); }
 need(raw.length > 0 && raw.length <= maximum && btoa(raw) === value);
 return Uint8Array.from(raw, char => char.charCodeAt(0));
}

/** Verifies equal paired TLS origins. This proof neither registers a target
 * nor authorizes a provider call. The owner checks its fresh grant again. */
export function createOrdinaryOriginHttp(db: D1Database, current: () => boolean, now = Date.now, catalog?:string) {
 const authority = `FROM ordinary_host_wake_role_jobs r
 JOIN native_paired_transport_originals p ON p.credential_id=r.credential_id AND p.credential_hash=r.credential_hash
  AND p.ha_install_id=r.ha_install_id AND p.operation_id=r.transport_operation_id AND p.pairing_generation=r.pairing_generation
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash
 JOIN host_wake_ordinary_witnesses w ON w.credential_id=p.credential_id AND w.transport_operation_id=p.operation_id
  AND w.role_core_public_key_spki_b64=r.role_core_public_key_spki_b64
 JOIN host_wake_ordinary_counters c ON c.apple_key_sha256=p.apple_key_sha256 AND c.counter=w.assertion_counter AND c.claim_id=w.claim_id
 WHERE (t.disabled=0 AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.distribution_receipt_sha256 IS NOT NULL
 AND p.evidence_expires_at_ms>${sqlNow} AND r.state='verified' AND r.native_evidence_expires_at_ms>${sqlNow})
 AND (r.credential_id=? AND r.credential_hash=? AND r.ha_install_id=?
 AND r.role_operation_id=? AND r.transport_operation_id=? AND r.pairing_generation=?)
 AND (w.operation_id=? AND w.original_json=? AND w.paired_transport_sha256=?
 AND w.assertion_counter=? AND w.state='verified' AND w.expires_at_ms>${sqlNow})
 AND NOT EXISTS(SELECT 1 FROM host_wake_ordinary_withdrawals v WHERE v.credential_id=r.credential_id
  AND v.transport_operation_id=r.transport_operation_id AND v.consent_generation=w.consent_generation AND v.expires_at_ms>${sqlNow})
 AND ${currentDistribution(catalog)}`;
const exactAuthority = `EXISTS(SELECT 1 ${authority} AND (p.apple_key_sha256=? AND r.role_core_public_key_spki_b64=?
 AND p.evidence_expires_at_ms=? AND r.native_evidence_expires_at_ms=?
 AND p.original_json=? AND p.receipt_json=? AND p.core_public_spki=? AND r.challenge_json=?))`;
 return async (request: Request): Promise<Response | undefined> => {
  const path = new URL(request.url).pathname;
  if (!path.startsWith(ordinaryOriginPrefix)) return undefined;
  const action = path.slice(ordinaryOriginPrefix.length);
  let window: RequestWindow | undefined;
  try {
   need(request.method === "POST" && (action === "challenge" || action === "confirm") && request.url === origin + path &&
    !request.headers.has("origin") && !request.headers.has("cookie"));
   const work = new RequestWindow(now, request.signal);
   window = work;
   const live = () => current() && !work.signal.aborted;
   const credential = await authenticateInstallation(request, db, live);
   const input = await work.run(() => readFirstKeyBody(request, 8192, true));
   closed(input, ["version", "original", "current_witness", ...(action === "challenge" ? [] :
    ["challenge", "core_signature_b64url", "apple_proof"])]);
   need(input.version === 1 && live(), unavailable, 503);
   const original = decodeOrdinaryOriginOriginal(input.original, work.check());
   const witness = await work.run(() => resolveOrdinaryHostWakeWitness(db, request, input.current_witness, live, now));
   const distribution = await work.run(() => selectWakeDistribution(db,witness,now,work.signal,catalog));
   need(credential.id === witness.credentialID && credential.ha_install_id === witness.installationID &&
    original.ha_install_id === witness.installationID && original.transport_operation_id === witness.original.transport_operation_id &&
    original.pairing_generation === witness.pairingGeneration && original.session_binding_sha256 === witness.original.session_binding_sha256 &&
    original.consent_generation === witness.original.consent_generation &&
    original.original_authorize_request_sha256 === witness.original.original_authorize_request_sha256 &&
    original.expires_at_ms <= witness.expiresAt, unavailable, 503);
   const scope = [credential.id, credential.token_hash, credential.ha_install_id, original.role_operation_id,
    original.transport_operation_id, original.pairing_generation, witness.original.operation_id, canonical(witness.original),
    witness.scopeDigest, witness.assertionCounter, distribution.signedEnvironmentReceiptSha256];
   const stored = await work.run(() => db.prepare(`SELECT p.apple_key_sha256,r.role_core_public_key_spki_b64,
    p.evidence_expires_at_ms,r.native_evidence_expires_at_ms,p.original_json,p.receipt_json,p.core_public_spki,
    r.challenge_json AS role_challenge_json ${authority}`).bind(...scope).first<Authority>());
   need(stored && stored.role_core_public_key_spki_b64 === witness.roleCoreSPKI && live(), unavailable, 503);
   const roleChallenge=JSON.parse(stored.role_challenge_json);
   if(roleChallenge.resume===true) need(roleChallenge.selected_ha_origin_sha256===original.selected_ha_origin_sha256,unavailable,503);
   const currentPairDigest = await work.run(() => sha256Hex(canonical([
    "DJC-HOST-WAKE-ORDINARY-PAIRED-TRANSPORT-V1", credential.id, credential.ha_install_id, original.transport_operation_id,
    stored.original_json, stored.receipt_json, stored.core_public_spki, stored.apple_key_sha256,
    original.pairing_generation, stored.evidence_expires_at_ms,
   ])));
   need(currentPairDigest === witness.scopeDigest, unavailable, 503);
   const authorityValues = [...scope, stored.apple_key_sha256, stored.role_core_public_key_spki_b64,
    stored.evidence_expires_at_ms, stored.native_evidence_expires_at_ms, stored.original_json, stored.receipt_json,
    stored.core_public_spki, stored.role_challenge_json];
   const retainUntil = Math.min(stored.evidence_expires_at_ms, stored.native_evidence_expires_at_ms);
   const originalJSON = canonical(original);
   const witnessDigest = await work.run(() => sha256Hex(canonical(witness.original)));
   const at = work.check();
   need(live() && original.expires_at_ms <= retainUntil && at < original.expires_at_ms, unavailable, 503);
   if (action === "challenge") {
    const challenge = decodeOrdinaryOriginChallenge({
     version: 1, audience: ordinaryOriginAudience, challenge_id: crypto.randomUUID(),
     nonce_b64url: base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
     expires_at_ms: Math.min(at + 5000, original.expires_at_ms),
    }, at, original);
    const [,, inserted] = await work.run(() => db.batch([
     db.prepare(`DELETE FROM ordinary_host_wake_origin_challenges
      WHERE proof_expires_at_ms<=${sqlNow} OR (proof_counter IS NULL AND expires_at_ms<=${sqlNow})`),
     db.prepare(`DELETE FROM ordinary_host_wake_origin_counters WHERE retain_until_ms<=${sqlNow}`),
     db.prepare(`INSERT INTO ordinary_host_wake_origin_challenges
      (challenge_id,credential_id,role_operation_id,apple_key_sha256,original_json,witness_sha256,challenge_json,expires_at_ms,proof_expires_at_ms)
      SELECT ?,?,?,?,?,?,?,?,? WHERE ${exactAuthority} AND ?>${sqlNow}
      AND (SELECT count(*) FROM ordinary_host_wake_origin_challenges WHERE proof_counter IS NULL)<4096
      AND (SELECT count(*) FROM ordinary_host_wake_origin_challenges WHERE credential_id=? AND proof_counter IS NULL)<32`)
      .bind(challenge.challenge_id, credential.id, original.role_operation_id, stored.apple_key_sha256,
       originalJSON, witnessDigest, canonical(challenge), challenge.expires_at_ms, original.expires_at_ms, ...authorityValues,
       challenge.expires_at_ms, credential.id),
    ]));
    need(inserted.meta.changes === 1 && live() && work.check() < challenge.expires_at_ms, unavailable, 503);
    return Response.json(challenge, {headers});
   }

   const challenge = decodeOrdinaryOriginChallenge(input.challenge, at, original);
   const challengeValues = [challenge.challenge_id, credential.id, original.role_operation_id, stored.apple_key_sha256,
    originalJSON, witnessDigest, canonical(challenge), challenge.expires_at_ms, original.expires_at_ms];
   const pending = `challenge_id=? AND credential_id=? AND role_operation_id=? AND apple_key_sha256=?
    AND original_json=? AND witness_sha256=? AND challenge_json=? AND expires_at_ms=? AND proof_expires_at_ms=?
    AND proof_counter IS NULL AND expires_at_ms>${sqlNow}`;
   need(await work.run(() => db.prepare(`SELECT 1 FROM ordinary_host_wake_origin_challenges WHERE ${pending}`)
    .bind(...challengeValues).first()), unavailable, 503);
   const transcript = ordinaryOriginSigningBytes(challenge, original);
   const coreKey = await work.run(() => crypto.subtle.importKey("spki", standardBase64(stored.role_core_public_key_spki_b64, 91),
    {name: "ECDSA", namedCurve: "P-256"}, false, ["verify"]));
   need(typeof input.core_signature_b64url === "string");
   const coreProof = Uint8Array.from(bytes(input.core_signature_b64url, 64));
   need(await work.run(() => crypto.subtle.verify({name: "ECDSA", hash: "SHA-256"}, coreKey, coreProof, transcript)),
    unavailable, 403);
   const proof = input.apple_proof;
   closed(proof, ["key_id_b64", "public_key_spki_b64", "assertion_b64"]);
   const policy = widgetInstallationTarget("ios", distribution.environment)?.apple;
   need(policy && typeof proof.key_id_b64 === "string" && standardBase64(proof.key_id_b64, 32).length === 32 &&
    typeof proof.public_key_spki_b64 === "string" && standardBase64(proof.public_key_spki_b64, 91).length === 91 &&
    await work.run(() => sha256Hex(String(proof.key_id_b64))) === stored.apple_key_sha256, unavailable, 403);
   const latest = await work.run(() => db.prepare(`SELECT proof_counter AS counter FROM ordinary_host_wake_origin_counters
    WHERE apple_key_sha256=? AND retain_until_ms>${sqlNow}`).bind(stored.apple_key_sha256).first<{counter: number | null}>());
   const counter = await verifyNativeAssertionCrypto(standardBase64(proof.assertion_b64, 2048), transcript, {
    public_key_spki_b64: proof.public_key_spki_b64, native_key_id_b64: proof.key_id_b64,
    counter: Math.max(witness.assertionCounter, latest?.counter ?? 0),
   }, {profile: "host_wake_apple_assertion_properties_v2", app_identifier: policy.app_identifier,
    bundle_version: distribution.build, launch_validation_category_b64: policy.launch_validation_category_b64}, work);
   need(counter !== null && live() && work.check() < challenge.expires_at_ms, unavailable, 403);
   const [, saved] = await work.run(() => db.batch([
    db.prepare(`INSERT INTO ordinary_host_wake_origin_counters (apple_key_sha256,proof_counter,challenge_id,retain_until_ms)
     SELECT ?,?,?,? WHERE ${exactAuthority} AND EXISTS(SELECT 1 FROM ordinary_host_wake_origin_challenges WHERE ${pending})
     ON CONFLICT(apple_key_sha256) DO UPDATE SET proof_counter=excluded.proof_counter,challenge_id=excluded.challenge_id,
      retain_until_ms=excluded.retain_until_ms WHERE proof_counter<excluded.proof_counter AND retain_until_ms>${sqlNow}`)
     .bind(stored.apple_key_sha256, counter, challenge.challenge_id, retainUntil, ...authorityValues, ...challengeValues),
    db.prepare(`UPDATE ordinary_host_wake_origin_challenges SET proof_counter=? WHERE ${pending} AND ${exactAuthority}
     AND EXISTS(SELECT 1 FROM ordinary_host_wake_origin_counters
      WHERE apple_key_sha256=? AND proof_counter=? AND challenge_id=? AND retain_until_ms>${sqlNow})`)
     .bind(counter, ...challengeValues, ...authorityValues, stored.apple_key_sha256, counter, challenge.challenge_id),
   ]));
   need(saved.meta.changes === 1 && live() && work.check() < challenge.expires_at_ms, unavailable, 503);
   return Response.json({version: 1, state: "verified", challenge_id: challenge.challenge_id,
    selected_ha_origin_sha256: original.selected_ha_origin_sha256, expires_at_ms: original.expires_at_ms}, {headers});
  } catch (error) {
   return Response.json({error: error instanceof SurfaceError ? error.code : unavailable},
    {status: error instanceof SurfaceError ? error.status : 503, headers});
  } finally { window?.close(); }
 };
}

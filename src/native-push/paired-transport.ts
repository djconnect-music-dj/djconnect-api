import { ordinaryPairedMobileDistributionSQL, selectOrdinarySignedDistribution } from "../host-wake-receiving/ordinary-distribution";
import { base64Url, sha256Hex } from "../crypto";
import { bytes, closed, hex, id } from "../surface-push/issuer-wire";
import { canonical, need, SurfaceError } from "../surface-push/wire";
import { consumeFirstKeyApple, createWidgetFirstKeyAppleVerifier } from "./first-key-apple";
import { readFirstKeyBody } from "./first-key-service";
import { authenticateInstallation } from "./installation-publisher";
import { widgetInstallationTarget } from "./installation-policy";

export const pairedTransportPrefix = "/v1/push/native/installation/transport/";
const registerPath = pairedTransportPrefix + "register";
const audience = "djconnect-installation-paired-transport";
const domain = "DJC-INSTALLATION-PAIRED-TRANSPORT-V1";
const nowSQL = "CAST(unixepoch('subsec') * 1000 AS INTEGER)";
const active = "EXISTS(SELECT 1 FROM install_tokens WHERE id=? AND token_hash=? AND ha_install_id=? AND disabled=0)";
const mobileCatalog = `FROM ordinary_host_wake_distributions d WHERE d.apns_environment=? AND d.retired=0 AND
 d.bundle_id='dev.djconnect.ios' AND d.team_id='ZEML4LPXH4' AND (d.ios=1 OR d.ipados=1)`;
const catalogAvailable = `EXISTS(SELECT 1 ${mobileCatalog})`;
const originalGuard = "credential_id=? AND credential_hash=? AND ha_install_id=? AND operation_id=? AND retired=0";
const originalFields = ["version", "operation_id", "pairing_generation", "pair_binding", "owner_binding",
 "device_binding", "core_key_thumbprint", "client_type", "apns_environment"] as const;
const responseHeaders = {"cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff"};

interface OriginalRow {
 original_json: string;
 challenge_json: string;
 challenge_expires_at_ms: number;
 receipt_json: string | null;
 evidence_expires_at_ms: number | null;
 apple_policy_sha256: string | null;
}

export function pairedTransportSigningBytes(challenge: unknown, original: unknown): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([domain, "POST", registerPath, challenge, original])));
}

function decodeBase64(value: unknown, maxBytes: number): Uint8Array<ArrayBuffer> {
 need(typeof value === "string" && value.length <= Math.ceil(maxBytes / 3) * 4);
 let decoded: string;
 try { decoded = atob(value); } catch { throw new SurfaceError(400, "invalid_request"); }
 need(decoded.length > 0 && decoded.length <= maxBytes && btoa(decoded) === value);
 return Uint8Array.from(decoded, char => char.charCodeAt(0));
}

async function digestBytes(value: Uint8Array<ArrayBuffer>): Promise<string> {
 const result = await crypto.subtle.digest("SHA-256", value);
 return Array.from(new Uint8Array(result), byte => byte.toString(16).padStart(2, "0")).join("");
}

/** Device-bound transport proof. Positive setup requires the protected mobile
 * distribution catalog. This receipt never conveys opt-in, dispatch, recipient
 * or native role authority. */
export function createPairedTransportEnrollment(db: D1Database, current: () => boolean) {
 return async (request: Request): Promise<Response> => {
  const live = () => current() && !request.signal.aborted;
  try {
   const path = new URL(request.url).pathname;
   const action = path.slice(pairedTransportPrefix.length);
   need(request.method === "POST" && (action === "challenge" || action === "register" || action === "retire" || action === "status") &&
    request.url === "https://api.djconnect.dev" + pairedTransportPrefix + action &&
    !request.headers.has("origin") && !request.headers.has("cookie"), "native_transport_route", 404);
   const credential = await authenticateInstallation(request, db, live);
   const principal = [credential.id, credential.token_hash, credential.ha_install_id];
   const input = await readFirstKeyBody(request, action === "register" ? 16_384 : 4096, true);
   closed(input, action === "challenge" ? originalFields : action === "retire" || action === "status" ?
    ["version", "operation_id", "pair_binding"] : ["version", "operation_id", "core_public_key_spki_b64", "core_signature_b64url", "apple_proof"]);
   need(input.version === 1 && live());
   id(input.operation_id);
   const scope = [...principal, input.operation_id];

   if (action === "challenge") {
    id(input.pairing_generation);
    need((input.client_type === "ios" || input.client_type === "macos") &&
     (input.apns_environment === "sandbox" || input.apns_environment === "production"));
    for (const name of ["pair_binding", "owner_binding", "device_binding", "core_key_thumbprint"]) hex(input[name]);
    const target = widgetInstallationTarget(input.client_type, input.apns_environment);
    need(input.client_type === "ios" && target && live(), "native_transport_apple_policy_unavailable", 503);
    const catalog = await db.prepare(`SELECT 1 ${mobileCatalog} LIMIT 1`).bind(input.apns_environment).first();
    need(catalog && live(), "native_transport_apple_policy_unavailable", 503);
    const applePolicyHash = await sha256Hex(canonical(target.apple));
    const original = canonical(input);
    const {operation_id: _operation, ...paired} = input;
    const pairedJSON = canonical(paired);
    const pair = [...principal, input.pair_binding, input.pairing_generation];
    const pairSQL = "credential_id=? AND credential_hash=? AND ha_install_id=? AND pair_binding=? AND pairing_generation=?";
    const expiry = Date.now() + 120_000;
    const challenge = canonical({version: 1, audience, operation_id: input.operation_id,
     ha_install_id: credential.ha_install_id, install_credential_id: credential.id,
     challenge_id: crypto.randomUUID(), challenge_nonce: base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
     expires_at_ms: expiry});
    await db.batch([
     db.prepare(`UPDATE native_paired_transport_originals SET retired=1,retirement_reason='expired'
      WHERE ${pairSQL} AND retired=0 AND json_remove(original_json,'$.operation_id')=? AND ${active}
      AND receipt_json IS NULL AND challenge_expires_at_ms<=${nowSQL}`)
      .bind(...pair,pairedJSON,...principal),
     db.prepare(`INSERT INTO native_paired_transport_originals
      (credential_id,credential_hash,ha_install_id,operation_id,pairing_generation,pair_binding,original_json,challenge_json,
       challenge_expires_at_ms,apple_policy_sha256)
      SELECT ?,?,?,?,?,?,?,?,?,? WHERE ${active} AND ?>${nowSQL} AND ${catalogAvailable}
       AND NOT EXISTS(SELECT 1 FROM native_paired_transport_originals WHERE ${pairSQL}
         AND (retirement_reason='withdrawn' OR json_remove(original_json,'$.operation_id')<>?))
       AND ((SELECT count(*) FROM native_paired_transport_originals WHERE credential_id=? AND retired=0)<64
        OR EXISTS(SELECT 1 FROM native_paired_transport_originals WHERE credential_id=? AND operation_id=? AND retired=0))
      ON CONFLICT DO NOTHING`).bind(...scope,input.pairing_generation,input.pair_binding,original,challenge,expiry,applePolicyHash,
       ...principal,expiry,input.apns_environment,...pair,pairedJSON,credential.id,credential.id,input.operation_id),
    ]);
    const row = await db.prepare(`SELECT challenge_json,challenge_expires_at_ms FROM native_paired_transport_originals
     WHERE ${originalGuard} AND ${active} AND receipt_json IS NULL AND challenge_expires_at_ms>${nowSQL}
      AND original_json=? AND apple_policy_sha256=? AND ${catalogAvailable}`).bind(...scope,...principal,original,applePolicyHash,input.apns_environment).first<OriginalRow>();
    need(row && live() && Date.now() < row.challenge_expires_at_ms, "native_transport_original_conflict", 409);
    return Response.json(JSON.parse(row.challenge_json), {headers: responseHeaders});
   }

   if (action === "status") {
    hex(input.pair_binding);
    const row = await db.prepare(`SELECT CASE WHEN p.operation_id IS NULL THEN 'absent' WHEN p.retirement_reason='withdrawn' THEN 'retired'
      WHEN ?=1 AND p.receipt_json IS NULL AND p.challenge_expires_at_ms<=${nowSQL}
       AND (p.retired=0 OR p.retirement_reason='expired') THEN 'expired_unregistered'
      WHEN p.retired=1 OR (p.receipt_json IS NULL AND p.challenge_expires_at_ms<=${nowSQL}) THEN 'expired'
      WHEN p.receipt_json IS NULL THEN 'pending'
      WHEN p.evidence_expires_at_ms IS NULL OR p.evidence_expires_at_ms<=${nowSQL}
       OR NOT ${ordinaryPairedMobileDistributionSQL} THEN 'stale' ELSE 'registered' END state,
      CASE WHEN p.receipt_json IS NULL THEN p.challenge_expires_at_ms ELSE p.evidence_expires_at_ms END expires_at_ms
     FROM install_tokens t LEFT JOIN native_paired_transport_originals p ON p.credential_id=t.id AND p.credential_hash=t.token_hash
      AND p.ha_install_id=t.ha_install_id AND p.operation_id=? AND p.pair_binding=?
     WHERE t.id=? AND t.token_hash=? AND t.ha_install_id=? AND t.disabled=0`)
     .bind(request.headers.get("X-DJConnect-Paired-Transport-Status") === "2" ? 1 : 0,
      input.operation_id,input.pair_binding,...principal).first<{state:string;expires_at_ms:number|null}>();
    need(row && live(), "native_transport_original_conflict", 409);
    return Response.json({version:1,state:row.state,expires_at_ms:row.expires_at_ms},{headers:responseHeaders});
   }

   if (action === "retire") {
    hex(input.pair_binding);
    const retired = await db.prepare(`UPDATE native_paired_transport_originals AS row SET retired=1,retirement_reason='withdrawn'
     WHERE row.credential_id=? AND row.credential_hash=? AND row.ha_install_id=? AND row.pair_binding=?
      AND EXISTS(SELECT 1 FROM native_paired_transport_originals original
       WHERE original.credential_id=row.credential_id AND original.credential_hash=row.credential_hash AND original.ha_install_id=row.ha_install_id
        AND original.operation_id=? AND original.pair_binding=row.pair_binding AND original.pairing_generation=row.pairing_generation)
      AND ${active} RETURNING retired`).bind(...principal,input.pair_binding,input.operation_id,...principal).first();
    need(retired && live(), "native_transport_original_conflict", 409);
    return Response.json({version: 1, state: "retired"}, {headers: responseHeaders});
   }

   const row = await db.prepare(`SELECT original_json,challenge_json,challenge_expires_at_ms,receipt_json,evidence_expires_at_ms,apple_policy_sha256
    FROM native_paired_transport_originals WHERE ${originalGuard} AND ${active}
      AND (challenge_expires_at_ms>${nowSQL} OR evidence_expires_at_ms>${nowSQL})`)
    .bind(...scope, ...principal).first<OriginalRow>();
   const deadline = row?.receipt_json ? row.evidence_expires_at_ms : row?.challenge_expires_at_ms;
   need(row && deadline && live() && Date.now() < deadline, "native_transport_original_conflict", 409);
   const original = JSON.parse(row.original_json);
   const challenge = JSON.parse(row.challenge_json);
   const transcript = pairedTransportSigningBytes(challenge, original);
   const spki = decodeBase64(input.core_public_key_spki_b64, 91);
   need(spki.length === 91 && await digestBytes(spki) === original.core_key_thumbprint,
    "native_transport_core_proof_required", 403);
   const core = await crypto.subtle.importKey("spki", spki, {name: "ECDSA", namedCurve: "P-256"}, false, ["verify"]);
   need(typeof input.core_signature_b64url === "string" && await crypto.subtle.verify({name: "ECDSA", hash: "SHA-256"},
    core, bytes(input.core_signature_b64url, 64), transcript), "native_transport_core_proof_required", 403);
   const proof = input.apple_proof;
   closed(proof, ["key_id_b64", "proof_b64"]);
   need(typeof proof.key_id_b64 === "string" && decodeBase64(proof.key_id_b64, 32).length === 32);
   const [transcriptHash, appleKeyHash] = await Promise.all([digestBytes(transcript), sha256Hex(proof.key_id_b64)]);
   const attestation = decodeBase64(proof.proof_b64, 10_000);
   // Recover a lost reply from the exact retained original. The signed Core
   // request can read back the receipt only while that same evidence is live.
   if (row.receipt_json) {
    const recovered = await db.prepare(`SELECT receipt_json FROM native_paired_transport_originals p
     WHERE ${originalGuard} AND ${active} AND receipt_json=? AND apple_key_sha256=?
      AND evidence_expires_at_ms=? AND evidence_expires_at_ms>${nowSQL} AND ${ordinaryPairedMobileDistributionSQL}`)
     .bind(...scope, ...principal, row.receipt_json, appleKeyHash, deadline).first<{receipt_json: string}>();
    need(recovered && live() && Date.now() < deadline, "native_transport_original_conflict", 409);
    return Response.json(JSON.parse(recovered.receipt_json), {headers: responseHeaders});
   }
   need(original.client_type === "ios" &&
    (original.apns_environment === "sandbox" || original.apns_environment === "production"), "native_transport_apple_proof_required", 403);
   const target = widgetInstallationTarget(original.client_type, original.apns_environment);
   need(target && await sha256Hex(canonical(target.apple)) === row.apple_policy_sha256 && live(),
    "native_transport_apple_policy_unavailable", 503);
   const available = await db.prepare(`SELECT 1 ${mobileCatalog} LIMIT 1`).bind(original.apns_environment).first();
   need(available && live(), "native_transport_apple_policy_unavailable", 503);
   const verify = createWidgetFirstKeyAppleVerifier(target.apple);
   const decision = await verify(attestation, proof.key_id_b64, transcript, row.challenge_expires_at_ms, request.signal);
   const evidence = consumeFirstKeyApple(decision, transcript, proof.key_id_b64);
   need(evidence && live(), "native_transport_apple_proof_required", 403);
   const expires = Math.min(evidence.evidence_expires_at_ms, evidence.status_expires_at_ms);
   // The neutral app identifier covers both physical mobile families. Exact
   // iPhone/iPad and channel roles are checked by their independent consumers.
   const catalogDeadline = Math.min(row.challenge_expires_at_ms, expires);
   const {bundle_version: signedBuild} = JSON.parse(evidence.policy_json);
   need(typeof signedBuild === "string", "native_transport_apple_policy_unavailable", 503);
   const releases = await Promise.allSettled((["ios","ipados"] as const).map(platform =>
    selectOrdinarySignedDistribution(db,{original:{platform,apns_environment:original.apns_environment},
     assertedBundleVersion:signedBuild,expiresAt:catalogDeadline})));
   const distribution = releases.find(result => result.status === "fulfilled");
   need(distribution && live() && Date.now() < catalogDeadline, "native_transport_apple_policy_unavailable", 503);
   const receipt = canonical({version: 1, state: "registered", audience, operation_id: input.operation_id,
    ha_install_id: credential.ha_install_id, install_credential_id: credential.id,
    pairing_generation: original.pairing_generation, core_key_thumbprint: original.core_key_thumbprint,
    client_type: original.client_type, apns_environment: original.apns_environment, transcript_sha256: transcriptHash, evidence_expires_at_ms: expires});
   const registered = await db.prepare(`UPDATE OR IGNORE native_paired_transport_originals
    SET core_public_spki=?,evidence_expires_at_ms=?,apple_key_sha256=?,receipt_json=?,distribution_receipt_sha256=?
    WHERE ${originalGuard} AND ${active} AND receipt_json IS NULL AND original_json=? AND challenge_json=? AND apple_policy_sha256=?
     AND challenge_expires_at_ms>${nowSQL} AND ?>${nowSQL}
     AND EXISTS(SELECT 1 ${mobileCatalog} AND d.signed_receipt_sha256=? AND d.build=?) RETURNING receipt_json`)
    .bind(input.core_public_key_spki_b64, expires, appleKeyHash, receipt, distribution.value.signedEnvironmentReceiptSha256, ...scope, ...principal,
     row.original_json, row.challenge_json, row.apple_policy_sha256, expires, original.apns_environment,
     distribution.value.signedEnvironmentReceiptSha256, signedBuild).first<OriginalRow>();
   need(registered && live() && Date.now() < Math.min(row.challenge_expires_at_ms, expires), "native_transport_original_conflict", 409);
   return Response.json(JSON.parse(registered.receipt_json!), {headers: responseHeaders});
  } catch (error) {
   return Response.json({error: error instanceof SurfaceError ? error.code : "native_transport_unavailable"},
    {status: error instanceof SurfaceError ? error.status : 503, headers: responseHeaders});
  }
 };
}

import { pairedMobileReleaseEligibilitySQL, selectOrdinarySignedDistribution } from "../host-wake-receiving/ordinary-distribution";
import { base64Url, sha256Hex } from "../crypto";
import { bytes, closed, hex, id } from "../surface-push/issuer-wire";
import { canonical, need, SurfaceError } from "../surface-push/wire";
import { consumeFirstKeyApple, createWidgetFirstKeyAppleVerifier } from "./first-key-apple";
import { projectMacAlertMeasurementFence, readProjectMacAlertReleaseByCDHash } from "./project-release-catalog";
import { readFirstKeyBody } from "./first-key-service";
import { authenticateInstallation } from "./installation-publisher";
import { widgetInstallationTarget } from "./installation-policy";
import {nativeMacAttestationProfile,ordinaryMacCatalog,ordinaryMacPairedEligibilitySQL,selectOrdinaryMacSignedDistribution} from "./ordinary-mac-distribution";
import {projectMacAttestationProfile,projectMacCatalogSQL,projectMacRenewalExpirySQL,projectMobilePairedExpirySQL,projectMobileRowsSQL,selectProjectMacDistribution,selectProjectMobileDistribution} from "./project-release-runtime";
import { refreshAppleReceiptCertificateStatus } from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import { logRegistrationCommitted, logRegistrationFailure, registrationDiagnosticHeader } from "./registration-diagnostics";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";

export const pairedTransportPrefix = "/v1/push/native/installation/transport/";
const registerPath = pairedTransportPrefix + "register";
const audience = "djconnect-installation-paired-transport";
const domain = "DJC-INSTALLATION-PAIRED-TRANSPORT-V1";
const nowSQL = "CAST(unixepoch('subsec') * 1000 AS INTEGER)";
const active = "EXISTS(SELECT 1 FROM install_tokens WHERE id=? AND token_hash=? AND ha_install_id=? AND disabled=0)";
const mobileCatalogBase = `FROM ordinary_host_wake_distributions d WHERE d.retired=0 AND
 d.bundle_id='dev.djconnect.ios' AND d.team_id='ZEML4LPXH4' AND (d.ios=1 OR d.ipados=1)`;
const mobileCatalog = mobileCatalogBase + " AND d.apns_environment=?";
const catalogFor = (clientType: "ios"|"macos", profile: unknown, authority?:string) =>
 clientType==="ios" ? (authority ? `FROM (
  SELECT d.signed_receipt_sha256,d.build,d.apns_environment
  ${mobileCatalogBase}
  UNION ALL ${projectMobileRowsSQL(authority)}
 ) d WHERE d.apns_environment=?` : mobileCatalog) :
 profile===projectMacAttestationProfile&&authority ? projectMacCatalogSQL(authority) :
 ordinaryMacCatalog(profile===undefined?undefined:nativeMacAttestationProfile);

function pairedTarget(client: "ios"|"macos", realm: "sandbox"|"production", profile: unknown, authority?:string) {
 if (profile === undefined) return widgetInstallationTarget(client, realm);
 if (!authority || profile!==projectMacAttestationProfile || client!=="macos" || realm!=="sandbox") return;
 const target=widgetInstallationTarget(client,realm);
 return target && {...target,apple:{...target.apple,app_attest_environment:"production" as const}};
}

const profileFields = (profile: unknown) => profile === projectMacAttestationProfile ? {attestation_profile:profile} : {};
const pairReleaseSQL = (macEnabled: boolean,authority?:string) => macEnabled
 ? `((json_extract(p.original_json,'$.client_type')='ios' AND ${pairedMobileReleaseEligibilitySQL(authority)})
  OR ${ordinaryMacPairedEligibilitySQL(authority)})` : pairedMobileReleaseEligibilitySQL(authority);
// Only a previously verified receipt at its retained Apple deadline is
// replaceable. A missing record or shorter certificate-status lease is stale.
const expiredAppleEvidence = `p.receipt_json IS NOT NULL AND EXISTS(
 SELECT 1 FROM native_paired_transport_apple_status s
 WHERE s.credential_id=p.credential_id AND s.operation_id=p.operation_id
  AND p.evidence_expires_at_ms<=s.apple_evidence_expires_at_ms
  AND s.apple_evidence_expires_at_ms<=${nowSQL})`;
const originalGuard = "credential_id=? AND credential_hash=? AND ha_install_id=? AND operation_id=? AND retired=0";
const originalFields = ["version", "operation_id", "pairing_generation", "pair_binding", "owner_binding",
 "device_binding", "core_key_thumbprint", "client_type", "apns_environment"] as const;
const responseHeaders = {"cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff"};
const renewalLeadMs = 300_000;
const renewalRetryMs = 60_000;

interface OriginalRow {
 original_json: string;
 challenge_json: string;
 challenge_expires_at_ms: number;
 receipt_json: string | null;
 evidence_expires_at_ms: number | null;
 apple_policy_sha256: string | null;
 apple_key_sha256: string | null;
 distribution_receipt_sha256: string | null;
}
interface RenewalRow {
 receipt_json: string;
 core_public_spki: string;
 distribution_receipt_sha256: string;
 evidence_expires_at_ms: number;
 apple_evidence_expires_at_ms: number | null;
 project_release_expires_at_ms: number | null;
 mobile_project_release_expires_at_ms: number | null;
 is_project_release: number;
 catalog_current: number;
 issuer_b64: string | null;
 signer_b64: string | null;
}

export function pairedTransportRenewalBytes(operation: string, pairBinding: string, previousExpiry: number) {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-INSTALLATION-PAIRED-TRANSPORT-RENEWAL-V1", "POST", pairedTransportPrefix + "renew",
  operation,pairBinding,previousExpiry,
 ])));
}

async function renewAppleStatus(db: D1Database, scope: [string, string, string, string], pairBinding: string,
 previousExpiry: number, signature: Uint8Array<ArrayBuffer>,
 request: Request, live: () => boolean, macEnabled: boolean, authority: string | undefined,
 reportPhase: (phase: string) => void) {
 const [credentialId, credentialHash, installation, operation] = scope;
 const currentPair = `p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=? AND p.pair_binding=?
  AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.core_public_spki IS NOT NULL
  AND EXISTS(SELECT 1 FROM install_tokens t WHERE t.id=p.credential_id AND t.ha_install_id=p.ha_install_id
   AND t.token_hash=p.credential_hash AND t.disabled=0)`;
 const eligible = pairReleaseSQL(macEnabled,authority);
 const exactPair = `${currentPair} AND ${eligible}`;
 const params = [credentialId,credentialHash,installation,operation,pairBinding];
 const window = new RequestWindow(Date.now, AbortSignal.any([request.signal,AbortSignal.timeout(8_000)]));
 const reply = (expiry: number) => Response.json({
  version: 1, state: "registered", expires_at_ms: expiry,
 }, {headers: responseHeaders});
 try {
  reportPhase("renewal_current_pair");
  const row = await window.run(()=>db.prepare(`SELECT p.receipt_json,p.core_public_spki,p.distribution_receipt_sha256,p.evidence_expires_at_ms,
   s.apple_evidence_expires_at_ms,s.issuer_b64,s.signer_b64,(${eligible}) catalog_current,
   ${projectMacRenewalExpirySQL(authority)} project_release_expires_at_ms,
   ${authority ? projectMobilePairedExpirySQL(authority) : "NULL"} mobile_project_release_expires_at_ms,
   COALESCE(json_extract(p.original_json,'$.attestation_profile')='${projectMacAttestationProfile}',0) is_project_release
   FROM native_paired_transport_originals p LEFT JOIN native_paired_transport_apple_status s
    ON s.credential_id=p.credential_id AND s.operation_id=p.operation_id WHERE ${currentPair}`)
   .bind(...params).first<RenewalRow>());
  const at = window.check();
  need(row && live(), "native_transport_apple_renewal_unavailable", 409);
  reportPhase("renewal_current_catalog");
  need(row.catalog_current === 1, "native_transport_apple_renewal_unavailable", 409);
  reportPhase("renewal_retained_apple_status");
  need(row.apple_evidence_expires_at_ms !== null && row.issuer_b64 !== null && row.signer_b64 !== null,
   "native_transport_apple_renewal_unavailable", 409);
  reportPhase("renewal_apple_evidence_expiry");
  need(at < row.apple_evidence_expires_at_ms && row.evidence_expires_at_ms <= row.apple_evidence_expires_at_ms,
   "native_transport_apple_renewal_unavailable", 409);
  reportPhase("renewal_previous_expiry");
  need(previousExpiry <= row.evidence_expires_at_ms, "native_transport_apple_renewal_unavailable", 409);
  reportPhase("renewal_core_proof");
  const spki = decodeBase64(row.core_public_spki,91);
  need(spki.length === 91,"native_transport_core_proof_required",403);
  const key = await window.run(()=>crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
  const transcript = pairedTransportRenewalBytes(operation,pairBinding,previousExpiry);
  need(await window.run(()=>crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,transcript)) &&
   live(), "native_transport_core_proof_required",403);
  if (row.evidence_expires_at_ms > at + renewalLeadMs) return reply(row.evidence_expires_at_ms);
  reportPhase("renewal_previous_expiry");
  need(previousExpiry === row.evidence_expires_at_ms,"native_transport_apple_renewal_unavailable",409);

  const snapshot = `${exactPair} AND p.evidence_expires_at_ms=? AND p.receipt_json=? AND p.core_public_spki=?
   AND p.distribution_receipt_sha256=?`;
  const snapshotParams = [...params,row.evidence_expires_at_ms,row.receipt_json,row.core_public_spki,row.distribution_receipt_sha256];
  reportPhase("renewal_retry_snapshot");
  const claim = await window.run(()=>db.prepare(`UPDATE native_paired_transport_apple_status
   SET retry_after_ms=? WHERE credential_id=? AND operation_id=? AND retry_after_ms<=${nowSQL}
    AND apple_evidence_expires_at_ms=? AND apple_evidence_expires_at_ms>${nowSQL}
    AND EXISTS(SELECT 1 FROM native_paired_transport_originals p WHERE ${snapshot}) RETURNING retry_after_ms`)
   .bind(at + renewalRetryMs,credentialId,operation,row.apple_evidence_expires_at_ms,...snapshotParams)
   .first<{retry_after_ms:number}>());
  need(claim && live(), "native_transport_apple_renewal_unavailable", 409);
  reportPhase("renewal_certificate_status");
  const status = await refreshAppleReceiptCertificateStatus({issuer_b64:row.issuer_b64,signer_b64:row.signer_b64},window,fetch);
  const expires = Math.min(row.apple_evidence_expires_at_ms,status.expiresAt,
   row.is_project_release ? row.project_release_expires_at_ms??0 : Number.MAX_SAFE_INTEGER,
   row.mobile_project_release_expires_at_ms ?? Number.MAX_SAFE_INTEGER);
  reportPhase("renewal_expiry_advance");
  need(live() && expires > Math.max(window.check(),row.evidence_expires_at_ms), "native_transport_apple_renewal_unavailable", 409);
  reportPhase("renewal_commit_fence");
  const receipt = canonical({...JSON.parse(row.receipt_json),evidence_expires_at_ms:expires});
  const updated = await window.run(()=>db.prepare(`UPDATE native_paired_transport_originals AS p
    SET evidence_expires_at_ms=?,receipt_json=? WHERE ${snapshot} AND ?>${nowSQL}
    AND EXISTS(SELECT 1 FROM native_paired_transport_apple_status s
     WHERE s.credential_id=p.credential_id AND s.operation_id=p.operation_id
      AND s.retry_after_ms=? AND s.apple_evidence_expires_at_ms=? AND s.apple_evidence_expires_at_ms>=?)
    RETURNING evidence_expires_at_ms`)
   .bind(expires,receipt,...snapshotParams,expires,claim.retry_after_ms,row.apple_evidence_expires_at_ms,expires)
   .first<{evidence_expires_at_ms:number}>());
  need(updated?.evidence_expires_at_ms === expires && live() && window.check() < expires,
   "native_transport_apple_renewal_unavailable", 409);
  return reply(expires);
 } finally {
  window.close();
 }
}

export function pairedTransportSigningBytes(challenge: unknown, original: unknown): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([domain, "POST", registerPath, challenge, original])));
}

export function pairedTransportRestoreBytes(operation: string, pairBinding: string, proofHash: string): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-INSTALLATION-PAIRED-TRANSPORT-RESTORE-EVIDENCE-V1", "POST", pairedTransportPrefix + "restore-evidence",
  operation,pairBinding,proofHash,
 ])));
}

export function pairedTransportRecoveryBytes(operation: string, predecessor: string, pairBinding: string): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-INSTALLATION-PAIRED-TRANSPORT-RECOVER-EXPIRED-V1", "POST", pairedTransportPrefix + "challenge",
  operation,predecessor,pairBinding,
 ])));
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
export function createPairedTransportEnrollment(db: D1Database, current: () => boolean, macEnabled=false, authority?:string) {
 const activeCatalogPair=pairReleaseSQL(macEnabled,authority);
 return async (request: Request): Promise<Response> => {
  const live = () => current() && !request.signal.aborted;
  let registering = false;
  let registrationAuthenticated = false;
  let renewalAuthenticated = false;
  let phase = "request_validation";
  try {
   const path = new URL(request.url).pathname;
   const action = path.slice(pairedTransportPrefix.length);
   registering = path === registerPath && request.method === "POST";
   const restore = action === "restore-evidence";
   need(request.method === "POST" && (restore || action === "challenge" || action === "register" || action === "retire" || action === "status" || action === "renew") &&
    request.url === "https://api.djconnect.dev" + pairedTransportPrefix + action &&
    !request.headers.has("origin") && !request.headers.has("cookie"), "native_transport_route", 404);
   phase = "installation_authentication";
   const credential = await authenticateInstallation(request, db, live);
   registrationAuthenticated = registering;
   renewalAuthenticated = action === "renew";
   phase = "request_validation";
   const principal = [credential.id, credential.token_hash, credential.ha_install_id] as const;
   const input = await readFirstKeyBody(request, action === "register" || restore ? 16_384 : 4096, true);
   const hasProfile = typeof input === "object" && input !== null && Object.hasOwn(input,"attestation_profile");
   const profileExtension = hasProfile ? ["attestation_profile"] : [];
   const recoversExpiredEvidence = action === "challenge" && typeof input === "object" && input !== null &&
    Object.hasOwn(input,"expired_predecessor_id");
   closed(input, action === "challenge" ? [...originalFields,...profileExtension,
    ...(recoversExpiredEvidence ? ["expired_predecessor_id","expired_predecessor_signature_b64url"] : [])]
    : action === "status" ? ["version","operation_id","pair_binding",...profileExtension]
    : action === "retire" ? ["version", "operation_id", "pair_binding"]
    : action === "renew" ? ["version", "operation_id", "pair_binding", "previous_evidence_expires_at_ms", "core_signature_b64url"]
    : ["version", "operation_id", "core_public_key_spki_b64", "core_signature_b64url", "apple_proof"]);
   need(input.version === 1 && live());
   need(!hasProfile || macEnabled && authority && input.attestation_profile===projectMacAttestationProfile,"native_transport_apple_policy_unavailable",403);
   id(input.operation_id);
   const scope: [string,string,string,string] = [...principal, input.operation_id];

   if (action === "renew") {
    hex(input.pair_binding);
    const expiry = input.previous_evidence_expires_at_ms;
    need(typeof expiry === "number" && Number.isSafeInteger(expiry) && expiry > 0 && typeof input.core_signature_b64url === "string");
    const signature = Uint8Array.from(bytes(input.core_signature_b64url,64));
    return await renewAppleStatus(db,scope,input.pair_binding,expiry,signature,request,live,macEnabled,authority,
     value => { phase = value; });
   }

   if (action === "challenge") {
    id(input.pairing_generation);
    need((input.client_type === "ios" || input.client_type === "macos") &&
     (input.apns_environment === "sandbox" || input.apns_environment === "production"));
    for (const name of ["pair_binding", "owner_binding", "device_binding", "core_key_thumbprint"]) hex(input[name]);
    const target = pairedTarget(input.client_type, input.apns_environment,input.attestation_profile,authority);
    need((input.client_type === "ios" || macEnabled && input.apns_environment === "sandbox") && target && live(), "native_transport_apple_policy_unavailable", 503);
    const selectedCatalog = catalogFor(input.client_type,input.attestation_profile,authority);
    const catalogAvailable = `EXISTS(SELECT 1 ${selectedCatalog})`;
    const catalog = await db.prepare(`SELECT 1 ${selectedCatalog} LIMIT 1`).bind(input.apns_environment).first();
    need(catalog && live(), "native_transport_apple_policy_unavailable", 503);
    const applePolicyHash = await sha256Hex(canonical(target.apple));
    const {expired_predecessor_id: predecessor, expired_predecessor_signature_b64url: recoveryProof,
     ...registration} = input;
    if (recoversExpiredEvidence) {
     id(predecessor);
     need(input.client_type === "ios" && predecessor !== input.operation_id);
    }
    const original = canonical(registration);
    const {operation_id: _operation, ...paired} = registration;
    const pairedJSON = canonical(paired);
    const pair = [...principal, input.pair_binding, input.pairing_generation];
    const pairSQL = "credential_id=? AND credential_hash=? AND ha_install_id=? AND pair_binding=? AND pairing_generation=?";
    const expiry = Date.now() + 120_000;
    const challenge = canonical({version: 1, audience, operation_id: input.operation_id,
     ha_install_id: credential.ha_install_id, install_credential_id: credential.id,
     challenge_id: crypto.randomUUID(), challenge_nonce: base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
     expires_at_ms: expiry,...profileFields(input.attestation_profile)});
    const expiredPredecessor = `p.operation_id=? AND ${pairSQL} AND json_remove(p.original_json,'$.operation_id')=?
     AND p.apple_policy_sha256=? AND ${activeCatalogPair} AND ${expiredAppleEvidence}`;
    const predecessorScope = [predecessor,...pair,pairedJSON,applePolicyHash];
    let recoveryParameters: unknown[] = [];
    let requiresRetiredPredecessor = "";
    const retirements = [];
    if (recoversExpiredEvidence) {
     const previous = await db.prepare(`SELECT p.core_public_spki FROM native_paired_transport_originals p
      WHERE ${expiredPredecessor} AND (p.retired=0 OR p.retirement_reason='expired') AND ${active}`)
      .bind(...predecessorScope,...principal).first<{core_public_spki:string|null}>();
     need(previous?.core_public_spki && live(), "native_transport_original_conflict",409);
     const spki=decodeBase64(previous.core_public_spki,91);
     need(spki.length===91,"native_transport_core_proof_required",403);
     const key=await crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
     need(typeof recoveryProof === "string");
     const signature=Uint8Array.from(bytes(recoveryProof,64));
     id(predecessor);
     hex(input.pair_binding);
     need(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,
      pairedTransportRecoveryBytes(input.operation_id,predecessor,input.pair_binding)) && live(),
      "native_transport_core_proof_required",403);
     const verifiedPredecessor = expiredPredecessor + " AND p.core_public_spki=?";
     recoveryParameters = [...predecessorScope,previous.core_public_spki];
     retirements.push(db.prepare(`UPDATE native_paired_transport_originals AS p SET retired=1,retirement_reason='expired'
       WHERE ${verifiedPredecessor} AND p.retired=0 AND ${active}`).bind(...recoveryParameters,...principal));
     requiresRetiredPredecessor = `AND EXISTS(SELECT 1 FROM native_paired_transport_originals p
       WHERE ${verifiedPredecessor} AND p.retired=1 AND p.retirement_reason='expired')`;
    }
    retirements.push(db.prepare(`UPDATE native_paired_transport_originals SET retired=1,retirement_reason='expired'
      WHERE ${pairSQL} AND retired=0 AND json_remove(original_json,'$.operation_id')=? AND ${active}
       AND receipt_json IS NULL AND challenge_expires_at_ms<=${nowSQL} ${requiresRetiredPredecessor}`)
      .bind(...pair,pairedJSON,...principal,...recoveryParameters));
    await db.batch([
     ...retirements,
     db.prepare(`INSERT INTO native_paired_transport_originals
      (credential_id,credential_hash,ha_install_id,operation_id,pairing_generation,pair_binding,original_json,challenge_json,
       challenge_expires_at_ms,apple_policy_sha256)
      SELECT ?,?,?,?,?,?,?,?,?,? WHERE ${active} AND ?>${nowSQL} AND ${catalogAvailable}
       ${requiresRetiredPredecessor}
       AND NOT EXISTS(SELECT 1 FROM native_paired_transport_originals WHERE ${pairSQL}
         AND (retirement_reason='withdrawn' OR json_remove(original_json,'$.operation_id')<>?))
       AND ((SELECT count(*) FROM native_paired_transport_originals WHERE credential_id=? AND retired=0)<64
        OR EXISTS(SELECT 1 FROM native_paired_transport_originals WHERE credential_id=? AND operation_id=? AND retired=0))
      ON CONFLICT DO NOTHING`).bind(...scope,input.pairing_generation,input.pair_binding,original,challenge,expiry,applePolicyHash,
       ...principal,expiry,input.apns_environment,...recoveryParameters,...pair,pairedJSON,credential.id,credential.id,input.operation_id),
    ]);
    const row = await db.prepare(`SELECT challenge_json,challenge_expires_at_ms FROM native_paired_transport_originals
     WHERE ${originalGuard} AND ${active} AND receipt_json IS NULL AND challenge_expires_at_ms>${nowSQL}
      AND original_json=? AND apple_policy_sha256=? AND ${catalogAvailable} ${requiresRetiredPredecessor}`)
      .bind(...scope,...principal,original,applePolicyHash,input.apns_environment,...recoveryParameters).first<OriginalRow>();
    need(row && live() && Date.now() < row.challenge_expires_at_ms, "native_transport_original_conflict", 409);
    return Response.json(JSON.parse(row.challenge_json), {headers: responseHeaders});
   }

   if (action === "status") {
    hex(input.pair_binding);
    const contract = request.headers.get("X-DJConnect-Paired-Transport-Status");
    const row = await db.prepare(`SELECT CASE WHEN p.operation_id IS NULL THEN 'absent' WHEN p.retirement_reason='withdrawn' THEN 'retired'
      WHEN ?=1 AND p.receipt_json IS NULL AND p.challenge_expires_at_ms<=${nowSQL}
       AND (p.retired=0 OR p.retirement_reason='expired') THEN 'expired_unregistered'
      WHEN ?=1 AND json_extract(p.original_json,'$.client_type')='ios' AND ${activeCatalogPair}
       AND ${expiredAppleEvidence} THEN 'expired_apple_evidence'
      WHEN p.retired=1 OR (p.receipt_json IS NULL AND p.challenge_expires_at_ms<=${nowSQL}) THEN 'expired'
      WHEN p.receipt_json IS NULL THEN 'pending'
      WHEN p.evidence_expires_at_ms IS NULL OR p.evidence_expires_at_ms<=${nowSQL}
       OR NOT ${activeCatalogPair} THEN 'stale' ELSE 'registered' END state,
      CASE WHEN p.receipt_json IS NULL THEN p.challenge_expires_at_ms ELSE p.evidence_expires_at_ms END expires_at_ms
     FROM install_tokens t LEFT JOIN native_paired_transport_originals p ON p.credential_id=t.id AND p.credential_hash=t.token_hash
      AND p.ha_install_id=t.ha_install_id AND p.operation_id=? AND p.pair_binding=?
      AND json_extract(p.original_json,'$.attestation_profile') IS ?
     WHERE t.id=? AND t.token_hash=? AND t.ha_install_id=? AND t.disabled=0`)
     .bind(contract === "2" || contract === "3" ? 1 : 0, contract === "3" ? 1 : 0,
      input.operation_id,input.pair_binding,input.attestation_profile ?? null,...principal).first<{state:string;expires_at_ms:number|null}>();
    need(row && live(), "native_transport_original_conflict", 409);
    return Response.json({version:1,state:row.state,expires_at_ms:row.expires_at_ms,...profileFields(input.attestation_profile)},{headers:responseHeaders});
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

   phase = "load_original";
   const row = await db.prepare(`SELECT original_json,challenge_json,challenge_expires_at_ms,receipt_json,evidence_expires_at_ms,
    apple_policy_sha256,apple_key_sha256,distribution_receipt_sha256
    FROM native_paired_transport_originals p WHERE ${originalGuard} AND ${active}
      AND ${restore ? `p.receipt_json IS NOT NULL AND ${activeCatalogPair}`
       : `(challenge_expires_at_ms>${nowSQL} OR evidence_expires_at_ms>${nowSQL})`}`)
    .bind(...scope, ...principal).first<OriginalRow>();
   const deadline = restore ? Date.now()+8_000 : row?.receipt_json ? row.evidence_expires_at_ms : row?.challenge_expires_at_ms;
   need(row && deadline && live() && Date.now() < deadline, "native_transport_original_conflict", 409);
   const original = JSON.parse(row.original_json);
   const challenge = JSON.parse(row.challenge_json);
   phase = "verify_core_signature";
   const transcript = pairedTransportSigningBytes(challenge, original);
   const spki = decodeBase64(input.core_public_key_spki_b64, 91);
   need(spki.length === 91 && await digestBytes(spki) === original.core_key_thumbprint,
    "native_transport_core_proof_required", 403);
   const core = await crypto.subtle.importKey("spki", spki, {name: "ECDSA", namedCurve: "P-256"}, false, ["verify"]);
   const proof = input.apple_proof;
   closed(proof, ["key_id_b64", "proof_b64"]);
   need(typeof proof.key_id_b64 === "string" && decodeBase64(proof.key_id_b64, 32).length === 32);
   const coreTranscript = restore ? pairedTransportRestoreBytes(input.operation_id,original.pair_binding,await sha256Hex(canonical(proof)))
    : transcript;
   need(typeof input.core_signature_b64url === "string" && await crypto.subtle.verify({name: "ECDSA", hash: "SHA-256"},
    core, bytes(input.core_signature_b64url, 64), coreTranscript),"native_transport_core_proof_required",403);
   const [transcriptHash, appleKeyHash] = await Promise.all([digestBytes(transcript), sha256Hex(proof.key_id_b64)]);
   const attestation = decodeBase64(proof.proof_b64, 10_000);
   // Recover a lost reply from the exact retained original. The signed Core
   // request can read back the receipt only while that same evidence is live.
   if (row.receipt_json && !restore) {
    phase = "read_registered_receipt";
    const recovered = await db.prepare(`SELECT receipt_json FROM native_paired_transport_originals p
     WHERE ${originalGuard} AND ${active} AND receipt_json=? AND apple_key_sha256=?
      AND evidence_expires_at_ms=? AND evidence_expires_at_ms>${nowSQL} AND ${activeCatalogPair}`)
     .bind(...scope, ...principal, row.receipt_json, appleKeyHash, deadline).first<{receipt_json: string}>();
    need(recovered && live() && Date.now() < deadline, "native_transport_original_conflict", 409);
    return Response.json(JSON.parse(recovered.receipt_json), {headers: responseHeaders});
   }
   need((original.client_type === "ios" && (original.apns_environment === "sandbox" || original.apns_environment === "production")
    || macEnabled && original.client_type === "macos" && original.apns_environment === "sandbox"), "native_transport_apple_proof_required", 403);
   phase = "select_apple_policy";
   const releaseCatalog=catalogFor(original.client_type,original.attestation_profile,authority);
   const target = pairedTarget(original.client_type, original.apns_environment,original.attestation_profile,authority);
   need(target && await sha256Hex(canonical(target.apple)) === row.apple_policy_sha256 && live(),
    "native_transport_apple_policy_unavailable", 503);
   if (restore) {
    const returnsReceipt = original.client_type === "ios" &&
     request.headers.get("X-DJConnect-Paired-Transport-Restore-Receipt") === "1";
    const first = row.receipt_json && JSON.parse(row.receipt_json);
    need(first?.state === "registered" && first.operation_id === input.operation_id &&
     first.pairing_generation === original.pairing_generation && first.core_key_thumbprint === original.core_key_thumbprint &&
     challenge.expires_at_ms === row.challenge_expires_at_ms &&
     first.transcript_sha256 === transcriptHash && row.apple_key_sha256 === appleKeyHash &&
     row.distribution_receipt_sha256, "native_transport_apple_proof_required", 403);
    // A repeat returns without consuming provider budget. The complete pairing
    // and retained-release checks apply to every read and to the final write.
    const exists = await db.prepare(`SELECT 1 FROM native_paired_transport_originals p
     JOIN native_paired_transport_apple_status s USING(credential_id,operation_id)
     WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=?
     AND p.retired=0 AND p.apple_key_sha256=? AND ${active} AND ${activeCatalogPair}`)
     .bind(...scope,appleKeyHash,...principal).first();
    if (exists && live() && !returnsReceipt) {
     return Response.json({version:1,state:"retained"},{headers:responseHeaders});
    }
    const verify = createWidgetFirstKeyAppleVerifier(target.apple, {originalChallengeExpiry: row.challenge_expires_at_ms});
    const evidence = consumeFirstKeyApple(await verify(attestation,proof.key_id_b64,transcript,deadline,request.signal),
     transcript,proof.key_id_b64);
    need(evidence && live() && Date.now()<deadline,"native_transport_apple_proof_required",403);
    const {bundle_version:signedBuild} = JSON.parse(evidence.policy_json);
    if (exists) {
     // A key identifier is sufficient for the old receiptless acknowledgement.
     // Disclosing the original receipt also requires verified retained Apple bytes.
     const retained = await db.prepare(`SELECT s.first_receipt_json FROM native_paired_transport_originals p
      JOIN native_paired_transport_apple_status s USING(credential_id,operation_id)
      WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=?
      AND p.retired=0 AND p.apple_key_sha256=? AND p.distribution_receipt_sha256=?
      AND p.original_json=? AND p.challenge_json=? AND ${active} AND ${activeCatalogPair}
      AND EXISTS(SELECT 1 ${releaseCatalog} AND d.signed_receipt_sha256=p.distribution_receipt_sha256 AND d.build=?)
      AND json_remove(s.first_receipt_json,'$.evidence_expires_at_ms')=json_remove(p.receipt_json,'$.evidence_expires_at_ms')
      AND ?>${nowSQL}`)
      .bind(...scope,appleKeyHash,row.distribution_receipt_sha256,row.original_json,row.challenge_json,
       ...principal,original.apns_environment,signedBuild,deadline).first<{first_receipt_json:string}>();
     need(returnsReceipt && retained && live() && Date.now()<deadline, "native_transport_apple_proof_required",403);
     return Response.json({version:1,state:"retained",receipt:JSON.parse(retained.first_receipt_json)},{headers:responseHeaders});
    }
    const {issuer_b64,signer_b64}=evidence.receipt_certificates;
    const previousExpiry = row.evidence_expires_at_ms ?? 0;
    const originalProjectMobile=authority&&original.client_type==="ios"&&original.apns_environment==="sandbox"
     ? await db.prepare(`SELECT 1 FROM (${projectMobileRowsSQL(authority)}) d
         WHERE d.signed_receipt_sha256=? AND d.build=?`)
        .bind(row.distribution_receipt_sha256,signedBuild).first() : null;
    const project=original.attestation_profile===projectMacAttestationProfile&&authority
     ? await selectProjectMacDistribution(db,authority,signedBuild,request.signal)
     : originalProjectMobile&&authority
      ? await selectProjectMobileDistribution(db,authority,signedBuild,request.signal,row.distribution_receipt_sha256)
      : undefined;
    need(!project||project.signedEnvironmentReceiptSha256===row.distribution_receipt_sha256,
     "native_transport_apple_proof_required",403);
    const expiry = Math.min(Math.max(previousExpiry,Math.min(evidence.evidence_expires_at_ms,evidence.status_expires_at_ms)),
     project?.projectExpiry??Number.MAX_SAFE_INTEGER);
    need(typeof signedBuild==="string" && expiry > Date.now() && expiry<=evidence.evidence_expires_at_ms,
     "native_transport_apple_proof_required",403);
    const currentReceipt=canonical({...first,evidence_expires_at_ms:expiry});
    const exact = `p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=?
     AND p.retired=0 AND p.apple_key_sha256=? AND p.distribution_receipt_sha256=?
     AND ${active} AND ${activeCatalogPair}
     AND EXISTS(SELECT 1 ${releaseCatalog} AND d.signed_receipt_sha256=p.distribution_receipt_sha256
       AND d.build=?)`;
    const exactParams=[...scope,appleKeyHash,row.distribution_receipt_sha256,...principal,original.apns_environment,signedBuild];
    const [updated,retained]=await db.batch([
     db.prepare(`UPDATE native_paired_transport_originals AS p SET receipt_json=?,evidence_expires_at_ms=?
      WHERE ${exact} AND p.receipt_json=? AND p.evidence_expires_at_ms=? AND ?>${nowSQL}
      AND NOT EXISTS(SELECT 1 FROM native_paired_transport_apple_status s WHERE s.credential_id=p.credential_id
       AND s.operation_id=p.operation_id)`).bind(currentReceipt,expiry,...exactParams,row.receipt_json,previousExpiry,deadline),
     db.prepare(`INSERT INTO native_paired_transport_apple_status
      (credential_id,operation_id,first_receipt_json,issuer_b64,signer_b64,apple_evidence_expires_at_ms)
      SELECT p.credential_id,p.operation_id,?,?,?,? FROM native_paired_transport_originals p
      WHERE ${exact} AND p.receipt_json=? AND p.evidence_expires_at_ms=? AND ?>${nowSQL}
      ON CONFLICT(credential_id,operation_id) DO NOTHING`)
      .bind(row.receipt_json,issuer_b64,signer_b64,evidence.evidence_expires_at_ms,...exactParams,currentReceipt,expiry,deadline),
    ]);
    need(updated.meta.changes === 1 && retained.meta.changes === 1 && live(),
     "native_transport_apple_renewal_unavailable",409);
    return Response.json({version:1,state:"retained",...(returnsReceipt ? {receipt:first} : {})},
     {headers:responseHeaders});
   }
   const available = await db.prepare(`SELECT 1 ${releaseCatalog} LIMIT 1`).bind(original.apns_environment).first();
   need(available && live(), "native_transport_apple_policy_unavailable", 503);
   phase = "verify_apple_attestation";
   // Only the project Mac host may resolve an Apple-signed CDHash. Neither
   // the request nor its paired client can supply a build or measurement.
   const macAuthority = original.client_type === "macos" && original.apns_environment === "sandbox" &&
    original.attestation_profile === projectMacAttestationProfile ? authority : undefined;
   const measured: {proof?: Awaited<ReturnType<typeof readProjectMacAlertReleaseByCDHash>>} = {};
   const verify = createWidgetFirstKeyAppleVerifier(target.apple, undefined, !!macAuthority,
    macAuthority ? async (hash, signal) => {
     const proof = await readProjectMacAlertReleaseByCDHash(db, macAuthority, hash, signal);
     measured.proof = proof;
     return proof.signedBuild;
    } : undefined);
   const decision = await verify(attestation, proof.key_id_b64, transcript, row.challenge_expires_at_ms, request.signal);
   const evidence = consumeFirstKeyApple(decision, transcript, proof.key_id_b64);
   need(evidence && live(), "native_transport_apple_proof_required", 403);
   phase = "select_signed_release";
   let expires = Math.min(evidence.evidence_expires_at_ms, evidence.status_expires_at_ms);
   // The neutral app identifier covers both physical mobile families. Exact
   // iPhone/iPad and channel roles are checked by their independent consumers.
   let catalogDeadline = Math.min(row.challenge_expires_at_ms, expires);
   const {bundle_version: signedBuild, mac_cdhash_sha256: macHash} = JSON.parse(evidence.policy_json);
   need(typeof signedBuild === "string", "native_transport_apple_policy_unavailable", 503);
   const macProof = measured.proof;
   need(macProof ? macProof.measurement === macHash && macProof.signedBuild === signedBuild : macHash === undefined,
    "native_transport_apple_proof_required", 403);
   const measurementFence = macProof ? projectMacAlertMeasurementFence(macProof) : {sql:"",values:[]};
   const legacyMobile=original.client_type==="ios"
    ? (await Promise.allSettled((["ios","ipados"] as const).map(platform =>
       selectOrdinarySignedDistribution(db,{original:{platform,apns_environment:original.apns_environment},
        assertedBundleVersion:signedBuild,expiresAt:catalogDeadline})))).find(result=>result.status==="fulfilled")?.value
    : undefined;
   const project=original.attestation_profile===projectMacAttestationProfile&&authority
    ? await selectProjectMacDistribution(db,authority,signedBuild,request.signal)
    : !legacyMobile&&original.client_type==="ios"&&original.apns_environment==="sandbox"&&authority
     ? await selectProjectMobileDistribution(db,authority,signedBuild,request.signal)
     : undefined;
   need(!macProof || project?.signedEnvironmentReceiptSha256 === macProof.descriptorDigest,
    "native_transport_apple_proof_required", 403);
   if(project) {
    expires=Math.min(expires,project.projectExpiry);
    catalogDeadline=Math.min(catalogDeadline,expires);
   }
   const distribution = project ?? (original.client_type==="macos"
    ? await selectOrdinaryMacSignedDistribution(db,original.apns_environment,signedBuild,catalogDeadline,Date.now,original.attestation_profile)
    : legacyMobile);
   need(distribution && live() && Date.now() < catalogDeadline, "native_transport_apple_policy_unavailable", 503);
   const receipt = canonical({version: 1, state: "registered", audience, operation_id: input.operation_id,
    ha_install_id: credential.ha_install_id, install_credential_id: credential.id,
    pairing_generation: original.pairing_generation, core_key_thumbprint: original.core_key_thumbprint,
    client_type: original.client_type, apns_environment: original.apns_environment, transcript_sha256: transcriptHash, evidence_expires_at_ms: expires,...profileFields(original.attestation_profile)});
   const register = db.prepare(`UPDATE OR IGNORE native_paired_transport_originals
    SET core_public_spki=?,evidence_expires_at_ms=?,apple_key_sha256=?,receipt_json=?,distribution_receipt_sha256=?
    WHERE ${originalGuard} AND ${active} AND receipt_json IS NULL AND original_json=? AND challenge_json=? AND apple_policy_sha256=?
     AND challenge_expires_at_ms>${nowSQL} AND ?>${nowSQL}
     AND EXISTS(SELECT 1 ${releaseCatalog} AND d.signed_receipt_sha256=? AND d.build=?)
     ${measurementFence.sql} RETURNING receipt_json`)
    .bind(input.core_public_key_spki_b64, expires, appleKeyHash, receipt, distribution.signedEnvironmentReceiptSha256, ...scope, ...principal,
     row.original_json, row.challenge_json, row.apple_policy_sha256, expires, original.apns_environment,
     distribution.signedEnvironmentReceiptSha256, signedBuild, ...measurementFence.values);
   const {issuer_b64,signer_b64} = evidence.receipt_certificates;
   const retain = db.prepare(`INSERT INTO native_paired_transport_apple_status
     (credential_id,operation_id,first_receipt_json,issuer_b64,signer_b64,apple_evidence_expires_at_ms)
     SELECT p.credential_id,p.operation_id,?,?,?,? FROM native_paired_transport_originals p
     WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=?
      AND p.retired=0 AND p.receipt_json=? AND p.apple_key_sha256=?
     ON CONFLICT(credential_id,operation_id) DO NOTHING`)
    .bind(receipt,issuer_b64,signer_b64,evidence.evidence_expires_at_ms,...scope,receipt,appleKeyHash);
   phase = "persist_registration";
   const [registration] = await db.batch<OriginalRow>([register,retain]);
   const registered = registration.results[0];
   phase = registered ? "return_committed_receipt" : "registration_write_fence";
   need(registered && live() && Date.now() < Math.min(row.challenge_expires_at_ms, expires), "native_transport_original_conflict", 409);
   const response = Response.json(JSON.parse(registered.receipt_json!), {headers: responseHeaders});
   logRegistrationCommitted("paired_transport", request);
   return response;
  } catch (error) {
   const diagnostic = registering || renewalAuthenticated ? logRegistrationFailure("paired_transport", phase, error, request) : undefined;
   const response = Response.json({error: error instanceof SurfaceError ? error.code : "native_transport_unavailable"},
    {status: error instanceof SurfaceError ? error.status : 503, headers: responseHeaders});
   if (registrationAuthenticated && diagnostic) response.headers.set(registrationDiagnosticHeader, diagnostic);
   return response;
  }
 };
}

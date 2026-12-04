import { base64Url, sha256Hex } from "../crypto";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { authenticateInstallation } from "../native-push/installation-publisher";
import { widgetInstallationTarget } from "../native-push/installation-policy";
import { bytes, closed, id } from "../surface-push/issuer-wire";
import { canonical, need } from "../surface-push/wire";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
import { verifyNativeAssertionCrypto } from "../../coordinator/host-app-wake-receiving/native-assertion-crypto";
import { verifyAppleAttestationEvidence } from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import { selectOrdinarySignedDistribution } from "./ordinary-distribution";
import { resolveOrdinaryHostWakeWitness } from "./ordinary-paired-witness";

export const ordinaryNativeRolePrefix = "/v1/push/host-app-wake/enrollment/ordinary/native/";
const origin = "https://api.djconnect.dev";
const headers = {"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const error = "host_wake_ordinary_native_unavailable";
const nowSQL = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const jobScope = "credential_id=? AND credential_hash=? AND ha_install_id=? AND offer_id=? AND role_operation_id=? AND transport_operation_id=? AND pairing_generation=?";
const activeWitness = `EXISTS(SELECT 1 FROM host_wake_ordinary_witnesses w
 JOIN native_paired_transport_originals p ON p.credential_id=w.credential_id AND p.operation_id=w.transport_operation_id
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash AND t.disabled=0
 WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=? AND p.retired=0 AND p.distribution_receipt_sha256 IS NOT NULL AND p.evidence_expires_at_ms>${nowSQL}
 AND w.operation_id=? AND w.original_json=? AND w.paired_transport_sha256=? AND w.assertion_counter=? AND w.state='verified'
 AND w.expires_at_ms>${nowSQL})`;
const distributionCurrent = "EXISTS(SELECT 1 FROM ordinary_host_wake_distributions WHERE signed_receipt_sha256=? AND retired=0)";

type Consent = Awaited<ReturnType<typeof resolveOrdinaryHostWakeWitness>>["original"];
interface Offer { original_json:string; distribution_receipt_sha256:string; paired_transport_sha256:string; expires_at_ms:number }
interface Job { consent_json:string; challenge_json:string; distribution_receipt_sha256:string; expires_at_ms:number }
interface PairKey { apple_key_sha256:string; counter:number; claim_id:string }

export function ordinaryNativeRoleSigningBytes(challenge: unknown, currentWitness: Consent): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-HOST-WAKE-ORDINARY-NATIVE-ROLE-V1", "POST", ordinaryNativeRolePrefix+"complete", challenge, currentWitness,
 ])));
}

function fromB64(value: unknown, maximum: number): Uint8Array<ArrayBuffer> {
 need(typeof value === "string" && value.length <= Math.ceil(maximum/3)*4);
 const decoded = atob(value);
 need(decoded.length > 0 && decoded.length <= maximum && btoa(decoded) === value);
 return Uint8Array.from(decoded,char => char.charCodeAt(0));
}

function sameOriginalContext(a: Consent, b: Consent) {
 return a.transport_operation_id === b.transport_operation_id && a.platform === b.platform && a.apns_environment === b.apns_environment &&
  a.consent_generation === b.consent_generation && a.session_binding_sha256 === b.session_binding_sha256 &&
  a.role_core_key_thumbprint === b.role_core_key_thumbprint &&
  a.original_authorize_request_sha256 === b.original_authorize_request_sha256;
}

/** An actual ordinary native first-key verifier consuming an issued offer.
 * It verifies a role key on the same live paired device, and returns a retained
 * receipt. Provider/target routes still must consume that exact receipt. */
export function createOrdinaryNativeRoleHttp(db: D1Database, current: () => boolean, now = Date.now, appleStatusFetch: typeof fetch = fetch) {
 return async (request: Request): Promise<Response | undefined> => {
  const path = new URL(request.url).pathname;
  if (!path.startsWith(ordinaryNativeRolePrefix)) return undefined;
  const action = path.slice(ordinaryNativeRolePrefix.length);
  let window: RequestWindow | undefined;
  let claim: {id:string; scope:string[]} | undefined;
  try {
   need(request.method === "POST" && (action === "challenge" || action === "complete") && request.url === origin+path &&
    !request.headers.has("origin") && !request.headers.has("cookie"));
   const w = new RequestWindow(now,request.signal);
   window = w;
   const live = () => current() && !w.signal.aborted;
   const credential = await authenticateInstallation(request,db,live);
   const input = await w.run(() => readFirstKeyBody(request,action === "challenge" ? 4096 : 20_480,true));
   closed(input, ["version","offer_id","role_operation_id","current_witness",...(action === "challenge" ?
    ["native_key_id_b64","host_installation_id"] : ["core_signature_b64url","neutral_apple_proof","native_attestation_b64"])]);
   need(input.version === 1 && live());
   id(input.offer_id); id(input.role_operation_id);
   const witness = await w.run(() => resolveOrdinaryHostWakeWitness(db,request,input.current_witness,live,now));
   const release = await w.run(() => selectOrdinarySignedDistribution(db,witness,now));
   const original = witness.original;
   const principal = [credential.id,credential.token_hash,credential.ha_install_id];
   const scope = [...principal,input.offer_id,input.role_operation_id,original.transport_operation_id,witness.pairingGeneration];
   const witnessGuard = [...principal,original.transport_operation_id,original.operation_id,canonical(original),witness.scopeDigest,witness.assertionCounter];
   const distribution = release.signedEnvironmentReceiptSha256;
   need(witness.credentialID===credential.id && witness.installationID===credential.ha_install_id && live());

   if (action === "challenge") {
    id(input.host_installation_id);
    need(typeof input.native_key_id_b64 === "string" && fromB64(input.native_key_id_b64,32).length===32);
    const offer = await w.run(() => db.prepare(`SELECT original_json,distribution_receipt_sha256,paired_transport_sha256,expires_at_ms
     FROM ordinary_host_wake_enrollment_offers WHERE credential_id=? AND credential_hash=? AND ha_install_id=? AND offer_id=?
      AND expires_at_ms>${nowSQL}`).bind(...principal,input.offer_id).first<Offer>());
    const consent = (offer ? JSON.parse(offer.original_json) : null) as Consent | null;
    need(offer && consent && offer.paired_transport_sha256===witness.scopeDigest &&
     offer.distribution_receipt_sha256===distribution && sameOriginalContext(consent,original) && w.check()<offer.expires_at_ms);
    const roleKeyDigest = await w.run(() => sha256Hex(String(input.native_key_id_b64)));
    const duplicateKey = await w.run(() => db.prepare(`SELECT 1 FROM native_paired_transport_originals WHERE apple_key_sha256=?
     UNION ALL SELECT 1 FROM ordinary_host_wake_role_jobs WHERE native_key_sha256=? AND state='verified' LIMIT 1`)
     .bind(roleKeyDigest,roleKeyDigest).first());
    need(!duplicateKey && live());
    const expires = Math.min(consent.expires_at_ms,original.expires_at_ms,w.check()+15_000);
    const proposed = canonical({version:1,offer_id:input.offer_id,role_operation_id:input.role_operation_id,platform:release.platform,
     apns_environment:release.environment,host_bundle_id:release.bundle,host_installation_id:input.host_installation_id,
     native_key_id_b64:input.native_key_id_b64,signed_bundle_build:release.build,signed_environment_receipt_sha256:distribution,
     nonce:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),expires_at_ms:expires});
    const inserted = await w.run(() => db.prepare(`INSERT INTO ordinary_host_wake_role_jobs
     (credential_id,credential_hash,ha_install_id,offer_id,role_operation_id,transport_operation_id,pairing_generation,native_key_sha256,
      consent_json,challenge_json,distribution_receipt_sha256,expires_at_ms,state)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,?,'pending' WHERE ${activeWitness} AND ${distributionCurrent} AND ?>${nowSQL}
     AND EXISTS(SELECT 1 FROM host_wake_ordinary_witnesses w JOIN native_paired_transport_originals p
      ON p.credential_id=w.credential_id AND p.operation_id=w.transport_operation_id
      JOIN host_wake_ordinary_counters c ON c.apple_key_sha256=p.apple_key_sha256 AND c.counter=w.assertion_counter AND c.claim_id=w.claim_id
      WHERE w.credential_id=? AND w.transport_operation_id=? AND w.operation_id=? AND p.retired=0 AND w.state='verified'
      AND w.expires_at_ms>${nowSQL})
     AND (SELECT count(*) FROM ordinary_host_wake_role_jobs WHERE credential_id=? AND expires_at_ms>${nowSQL})<4
     AND EXISTS(SELECT 1 FROM ordinary_host_wake_enrollment_offers WHERE credential_id=? AND credential_hash=? AND ha_install_id=?
      AND offer_id=? AND paired_transport_sha256=? AND distribution_receipt_sha256=? AND expires_at_ms>${nowSQL})
     ON CONFLICT DO NOTHING RETURNING challenge_json`).bind(...scope,roleKeyDigest,canonical(consent),proposed,distribution,expires,
      ...witnessGuard,distribution,expires,credential.id,original.transport_operation_id,original.operation_id,
      credential.id,...principal,input.offer_id,witness.scopeDigest,distribution)
     .first<{challenge_json:string}>());
    need(inserted && live() && w.check()<expires);
    return Response.json(JSON.parse(inserted.challenge_json),{headers});
   }

   const [job,pair] = await w.run(() => Promise.all([
    db.prepare(`SELECT consent_json,challenge_json,distribution_receipt_sha256,expires_at_ms FROM ordinary_host_wake_role_jobs
     WHERE ${jobScope} AND state='pending' AND expires_at_ms>${nowSQL}`).bind(...scope).first<Job>(),
    db.prepare(`SELECT p.apple_key_sha256,c.counter,c.claim_id FROM native_paired_transport_originals p
     JOIN host_wake_ordinary_counters c ON c.apple_key_sha256=p.apple_key_sha256 WHERE p.credential_id=? AND p.credential_hash=?
      AND p.ha_install_id=? AND p.operation_id=? AND p.retired=0 AND p.distribution_receipt_sha256 IS NOT NULL AND p.evidence_expires_at_ms>${nowSQL}`)
     .bind(...principal,original.transport_operation_id).first<PairKey>(),
   ]));
   need(job && pair && pair.counter===witness.assertionCounter && live() && job.distribution_receipt_sha256===distribution &&
    sameOriginalContext(JSON.parse(job.consent_json),original));
   const challenge = JSON.parse(job.challenge_json);
   need(challenge.signed_bundle_build===release.build && challenge.apns_environment===release.environment &&
    challenge.host_bundle_id===release.bundle && w.check()<job.expires_at_ms);
   const transcript = ordinaryNativeRoleSigningBytes(challenge,original);
   const proof = input.neutral_apple_proof;
   closed(proof,["key_id_b64","public_key_spki_b64","assertion_b64"]);
   need(typeof input.core_signature_b64url==="string" && typeof proof.key_id_b64==="string" &&
    typeof proof.public_key_spki_b64==="string" && fromB64(proof.key_id_b64,32).length===32 && fromB64(proof.public_key_spki_b64,91).length===91 &&
    await w.run(() => sha256Hex(String(proof.key_id_b64)))===pair.apple_key_sha256);
   const core = await w.run(() => crypto.subtle.importKey("spki",fromB64(witness.roleCoreSPKI,91),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
   const sig = bytes(input.core_signature_b64url,64);
   need(await w.run(() => crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},core,sig,transcript)));
   const nativePolicy = widgetInstallationTarget("ios",release.environment)?.apple;
   need(nativePolicy && live());
   const claimID = crypto.randomUUID();
   const won = await w.run(() => db.prepare(`UPDATE ordinary_host_wake_role_jobs SET state='verifying',claim_id=?
    WHERE ${jobScope} AND state='pending' AND expires_at_ms>${nowSQL} AND ${activeWitness} AND ${distributionCurrent}`)
    .bind(claimID,...scope,...witnessGuard,distribution).run());
   need(won.meta.changes===1 && live());
   claim = {id:claimID,scope};
   const remaining = Math.min(job.expires_at_ms,witness.expiresAt)-w.check();
   need(remaining>0);
   const nativeWindow = new RequestWindow(now,AbortSignal.any([w.signal,AbortSignal.timeout(remaining)]));
   let counter: number | null;
   let evidence: Awaited<ReturnType<typeof verifyAppleAttestationEvidence>>;
   try {
    counter = await verifyNativeAssertionCrypto(fromB64(proof.assertion_b64,2048),transcript,
     {native_key_id_b64:proof.key_id_b64,public_key_spki_b64:proof.public_key_spki_b64,counter:pair.counter},
     {profile:"host_wake_apple_assertion_properties_v2",app_identifier:nativePolicy.app_identifier,bundle_version:release.build,
      launch_validation_category_b64:nativePolicy.launch_validation_category_b64},nativeWindow);
    need(counter!==null);
    // The actual Apple certificate, signed host identity/realm and new role key
    // must all attest exactly the same bytes as the existing device assertion.
    const {minimum_bundle_version: _floor,...policy} = nativePolicy;
    evidence = await verifyAppleAttestationEvidence(fromB64(input.native_attestation_b64,9216),transcript,
     challenge.native_key_id_b64,{...policy,bundle_version:release.build},nativeWindow,appleStatusFetch);
   } finally { nativeWindow.close(); }
   need(evidence && counter!==null && live() && w.check()<Math.min(job.expires_at_ms,witness.expiresAt));
   const exactClaim = `EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${jobScope} AND claim_id=?
    AND state='verifying' AND expires_at_ms>${nowSQL})`;
   const nativeEvidenceExpires = Math.min(evidence.expires,evidence.statusExpiresAt);
   const expiry = Math.min(original.expires_at_ms,nativeEvidenceExpires);
   const roleReceipt = canonical({version:1,state:"verified",role_operation_id:input.role_operation_id,offer_id:input.offer_id,
    apns_environment:release.environment,platform:release.platform,host_installation_id:challenge.host_installation_id,
    native_key_id_b64:challenge.native_key_id_b64,signed_environment_receipt_sha256:distribution,
    session_binding_sha256:original.session_binding_sha256,consent_generation:original.consent_generation,
    original_authorize_request_sha256:original.original_authorize_request_sha256,role_core_key_thumbprint:original.role_core_key_thumbprint,expires_at_ms:expiry});
   const [, finished] = await w.run(() => db.batch([
    db.prepare(`UPDATE host_wake_ordinary_counters SET counter=?,claim_id=? WHERE apple_key_sha256=? AND counter=? AND claim_id=?
     AND ${activeWitness} AND ${distributionCurrent} AND ${exactClaim}`)
     .bind(counter,claimID,pair.apple_key_sha256,pair.counter,pair.claim_id,...witnessGuard,distribution,...scope,claimID),
    db.prepare(`UPDATE ordinary_host_wake_role_jobs SET state='verified',role_receipt_json=?,native_public_key_spki_b64=?,role_core_public_key_spki_b64=?,native_evidence_expires_at_ms=? WHERE ${jobScope} AND claim_id=?
     AND state='verifying' AND expires_at_ms>${nowSQL} AND ?>${nowSQL} AND ${activeWitness} AND ${distributionCurrent}
     AND EXISTS(SELECT 1 FROM host_wake_ordinary_counters WHERE apple_key_sha256=? AND counter=? AND claim_id=?)`)
     .bind(roleReceipt,evidence.public_key_spki_b64,witness.roleCoreSPKI,nativeEvidenceExpires,...scope,claimID,expiry,...witnessGuard,distribution,pair.apple_key_sha256,counter,claimID),
   ]));
   need(finished.meta.changes===1 && live() && w.check()<expiry);
   return Response.json(JSON.parse(roleReceipt),{headers});
  } catch {
   if (claim) await db.prepare(`UPDATE ordinary_host_wake_role_jobs SET state='unknown' WHERE ${jobScope} AND claim_id=? AND state='verifying'`)
    .bind(...claim.scope,claim.id).run().catch(() => {});
   return Response.json({error},{status:503,headers});
  } finally { window?.close(); }
 };
}

import {selectWakeDistribution,currentDistribution} from "./ordinary-cover-distribution";
import { base64Url, sha256Hex } from "../crypto";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { authenticateInstallation } from "../native-push/installation-publisher";
import { widgetInstallationTarget } from "../native-push/installation-policy";
import { bytes, closed, hex, id } from "../surface-push/issuer-wire";
import { canonical, need } from "../surface-push/wire";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
import { verifyNativeAssertionCrypto } from "../../coordinator/host-app-wake-receiving/native-assertion-crypto";
import { refreshAppleReceiptCertificateStatus, verifyAppleAttestationEvidence,
 type AppleReceiptCertificates } from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import { resolveOrdinaryHostWakeWitness } from "./ordinary-paired-witness";

export const ordinaryNativeRolePrefix = "/v1/push/host-app-wake/enrollment/ordinary/native/";
const origin = "https://api.djconnect.dev";
const headers = {"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const error = "host_wake_ordinary_native_unavailable";
const nowSQL = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const jobScope = "credential_id=? AND credential_hash=? AND ha_install_id=? AND offer_id=? AND role_operation_id=? AND transport_operation_id=? AND pairing_generation=?";
type Consent = Awaited<ReturnType<typeof resolveOrdinaryHostWakeWitness>>["original"];
interface Offer { original_json:string; distribution_receipt_sha256:string; paired_transport_sha256:string; expires_at_ms:number }
interface Job { consent_json:string; challenge_json:string; distribution_receipt_sha256:string; expires_at_ms:number }
interface Retained {
 role_operation_id:string;native_key_sha256:string;native_public_key_spki_b64:string;native_evidence_expires_at_ms:number;
 native_assertion_counter:number;role_receipt_json:string;challenge_json:string;offer_id:string;
 apple_evidence_expires_at_ms:number|null;receipt_issuer_b64:string|null;receipt_signer_b64:string|null;status_retry_after_ms:number;
}
const matchingRole = `credential_id=? AND credential_hash=? AND ha_install_id=? AND transport_operation_id=?
 AND pairing_generation=? AND role_core_public_key_spki_b64=? AND state='verified'`;
const retainedScope = `${matchingRole} AND native_evidence_expires_at_ms>${nowSQL}`;
// Only role proof may reach an expired certificate-status row. No origin,
// target, lease or dispatch uses this predicate.
const resumableScope = `${matchingRole} AND COALESCE(apple_evidence_expires_at_ms,native_evidence_expires_at_ms)>${nowSQL}`;
const exactRetained = `${resumableScope} AND role_operation_id=? AND offer_id=? AND native_key_sha256=?
 AND native_public_key_spki_b64=? AND native_evidence_expires_at_ms=? AND native_assertion_counter=?
 AND role_receipt_json=? AND challenge_json=? AND apple_evidence_expires_at_ms IS ?
 AND receipt_issuer_b64 IS ? AND receipt_signer_b64 IS ? AND status_retry_after_ms=?`;
const renewalLeadMs = 300_000, renewalRetryMs = 60_000;
interface PairKey { apple_key_sha256:string; counter:number; claim_id:string }

export function ordinaryNativeRoleSigningBytes(challenge: unknown, currentWitness: Consent): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  (challenge as {resume?:boolean}).resume===true ? "DJC-HOST-WAKE-ORDINARY-NATIVE-ROLE-RESUME-V1" : "DJC-HOST-WAKE-ORDINARY-NATIVE-ROLE-V1", "POST", ordinaryNativeRolePrefix+"complete", challenge, currentWitness,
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
export function createOrdinaryNativeRoleHttp(db: D1Database, current: () => boolean, now = Date.now, appleStatusFetch: typeof fetch = fetch, catalog?:string) {
 const activeWitness = `EXISTS(SELECT 1 FROM host_wake_ordinary_witnesses w
 JOIN native_paired_transport_originals p ON p.credential_id=w.credential_id AND p.operation_id=w.transport_operation_id
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash AND t.disabled=0
 WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=? AND p.retired=0 AND p.distribution_receipt_sha256 IS NOT NULL AND p.evidence_expires_at_ms>${nowSQL}
 AND w.operation_id=? AND w.original_json=? AND w.paired_transport_sha256=? AND w.assertion_counter=? AND w.state='verified'
 AND w.expires_at_ms>${nowSQL} AND ${currentDistribution(catalog)})`;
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
   need(typeof input==="object" && input!==null);
   const resume=action==="challenge" ? "resume" in input && input.resume===true : Object.hasOwn(input,"native_assertion_b64");
   closed(input, ["version","offer_id","current_witness",...(action === "challenge" ?
    ["native_key_id_b64","host_installation_id",...(resume ? ["resume","selected_ha_origin_sha256"] : ["role_operation_id"])] :
    ["role_operation_id","core_signature_b64url","neutral_apple_proof",resume?"native_assertion_b64":"native_attestation_b64"])]);
   need(input.version === 1 && live());
   id(input.offer_id);
   if(resume && action==="challenge") hex(input.selected_ha_origin_sha256);
   else id(input.role_operation_id);
   const witness = await w.run(() => resolveOrdinaryHostWakeWitness(db,request,input.current_witness,live,now));
   const release = await w.run(() => selectWakeDistribution(db,witness,now,w.signal,catalog));
   const original = witness.original;
   const principal = [credential.id,credential.token_hash,credential.ha_install_id];
   const binding=[...principal,original.transport_operation_id,witness.pairingGeneration,witness.roleCoreSPKI];
   const retained=resume ? await w.run(()=>db.prepare(`SELECT role_operation_id,native_key_sha256,native_public_key_spki_b64,
     native_evidence_expires_at_ms,native_assertion_counter,role_receipt_json,challenge_json,offer_id
     ,apple_evidence_expires_at_ms,receipt_issuer_b64,receipt_signer_b64,status_retry_after_ms
     FROM ordinary_host_wake_role_jobs WHERE ${resumableScope}`).bind(...binding).first<Retained>()) : null;
   let certificateCeiling=Infinity;
   if(resume) {
    need(retained && retained.offer_id!==input.offer_id && (action==="challenge" || input.role_operation_id===retained.role_operation_id));
    const prior=retained.native_evidence_expires_at_ms;
    certificateCeiling=retained.apple_evidence_expires_at_ms??prior;
    need(Number.isSafeInteger(prior) && prior>0 && Number.isSafeInteger(certificateCeiling) &&
     prior<=certificateCeiling && w.check()<certificateCeiling);
    if(retained.apple_evidence_expires_at_ms!==null)
     need(retained.receipt_issuer_b64 && retained.receipt_signer_b64);
    else need(retained.receipt_issuer_b64===null && retained.receipt_signer_b64===null);
    const previous=JSON.parse(retained.role_receipt_json);
    need(previous.state==="verified" && previous.role_operation_id===retained.role_operation_id &&
     previous.platform===release.platform && previous.apns_environment===release.environment &&
     previous.role_core_key_thumbprint===original.role_core_key_thumbprint);
    if(action==="challenge") need(input.native_key_id_b64===previous.native_key_id_b64 &&
     input.host_installation_id===previous.host_installation_id);
   }
   const roleID=retained?.role_operation_id??input.role_operation_id;
   id(roleID);
   // Temporary slots are disjoint from external IDs. Never replace or reset the
   // attested key, assertion counter or role ID when changing session.
   const slot=resume ? "resume:"+input.offer_id : input.offer_id;
   const scope = [...principal,slot,resume?slot:roleID,original.transport_operation_id,witness.pairingGeneration];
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
    const duplicateKey = retained ? null : await w.run(() => db.prepare(`SELECT 1 FROM native_paired_transport_originals WHERE apple_key_sha256=?
     UNION ALL SELECT 1 FROM ordinary_host_wake_role_jobs WHERE state='verified' AND (native_key_sha256=?
      OR (credential_id=? AND transport_operation_id=? AND pairing_generation=?)) LIMIT 1`)
     .bind(roleKeyDigest,roleKeyDigest,credential.id,original.transport_operation_id,witness.pairingGeneration).first());
    need(!duplicateKey && (!retained || retained.native_key_sha256===roleKeyDigest) && live());
    const expires = Math.min(consent.expires_at_ms,original.expires_at_ms,w.check()+15_000,certificateCeiling);
    const proposed = canonical({version:1,offer_id:input.offer_id,role_operation_id:roleID,platform:release.platform,
     ...(resume?{resume:true,selected_ha_origin_sha256:input.selected_ha_origin_sha256}:{}),
     apns_environment:release.environment,host_bundle_id:release.bundle,host_installation_id:input.host_installation_id,
     native_key_id_b64:input.native_key_id_b64,signed_bundle_build:release.build,signed_environment_receipt_sha256:distribution,
     nonce:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),expires_at_ms:expires});
    const inserted = await w.run(() => db.prepare(`INSERT INTO ordinary_host_wake_role_jobs
     (credential_id,credential_hash,ha_install_id,offer_id,role_operation_id,transport_operation_id,pairing_generation,native_key_sha256,
      consent_json,challenge_json,distribution_receipt_sha256,expires_at_ms,state)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,?,'pending' WHERE ${activeWitness} AND ?>${nowSQL}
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
   need((challenge.resume===true)===resume && challenge.role_operation_id===roleID && challenge.offer_id===input.offer_id);
   if(retained) {
    const previous=JSON.parse(retained.role_receipt_json);
    need(previous.native_key_id_b64===challenge.native_key_id_b64 && previous.host_installation_id===challenge.host_installation_id);
    hex(challenge.selected_ha_origin_sha256);
   }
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
    WHERE ${jobScope} AND state='pending' AND expires_at_ms>${nowSQL} AND ${activeWitness}`)
    .bind(claimID,...scope,...witnessGuard,distribution).run());
   need(won.meta.changes===1 && live());
   claim = {id:claimID,scope};
   const remaining = Math.min(job.expires_at_ms,witness.expiresAt)-w.check();
   need(remaining>0);
   const nativeWindow = new RequestWindow(now,AbortSignal.any([w.signal,AbortSignal.timeout(remaining)]));
   let counter: number | null;
   let nativeEvidenceExpires:number, nativeSPKI:string;
   let nativeCounter:number|null=null;
   let receiptCertificates:AppleReceiptCertificates|undefined;
   let statusRetryAfter=retained?.status_retry_after_ms??0;
   const snapshot=retained ? [...binding,roleID,retained.offer_id,retained.native_key_sha256,
    retained.native_public_key_spki_b64,retained.native_evidence_expires_at_ms,retained.native_assertion_counter,
    retained.role_receipt_json,retained.challenge_json,retained.apple_evidence_expires_at_ms,
    retained.receipt_issuer_b64,retained.receipt_signer_b64] : [];
   const exactClaim = `EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${jobScope} AND claim_id=?
    AND state='verifying' AND expires_at_ms>${nowSQL})`;
   try {
    counter = await verifyNativeAssertionCrypto(fromB64(proof.assertion_b64,2048),transcript,
     {native_key_id_b64:proof.key_id_b64,public_key_spki_b64:proof.public_key_spki_b64,counter:pair.counter},
     {profile:"host_wake_apple_assertion_properties_v2",app_identifier:nativePolicy.app_identifier,bundle_version:release.build,
      launch_validation_category_b64:nativePolicy.launch_validation_category_b64},nativeWindow);
    need(counter!==null);
    if(retained) {
     nativeCounter=await verifyNativeAssertionCrypto(fromB64(input.native_assertion_b64,2048),transcript,
      {native_key_id_b64:challenge.native_key_id_b64,public_key_spki_b64:retained.native_public_key_spki_b64,
       counter:retained.native_assertion_counter},
      {profile:"host_wake_apple_assertion_properties_v2",app_identifier:nativePolicy.app_identifier,bundle_version:release.build,
       launch_validation_category_b64:nativePolicy.launch_validation_category_b64},nativeWindow);
     need(nativeCounter!==null && nativeCounter>retained.native_assertion_counter);
     // Neither assertion extends Apple evidence. Recheck the public receipt
     // signer only after both keys prove the exact current role and origin.
     nativeEvidenceExpires=retained.native_evidence_expires_at_ms;
     nativeSPKI=retained.native_public_key_spki_b64;
     const at=nativeWindow.check();
     if(certificateCeiling>nativeEvidenceExpires && nativeEvidenceExpires<=at+renewalLeadMs) {
      need(live() && retained.receipt_issuer_b64 && retained.receipt_signer_b64 && at>=statusRetryAfter);
      const reserved=await nativeWindow.run(()=>db.prepare(`UPDATE ordinary_host_wake_role_jobs SET status_retry_after_ms=?
       WHERE ${exactRetained} AND status_retry_after_ms<=${nowSQL} AND ${activeWitness} AND ${exactClaim}`)
       .bind(at+renewalRetryMs,...snapshot,statusRetryAfter,...witnessGuard,distribution,...scope,claimID).run());
      need(reserved.meta.changes===1 && live());
      statusRetryAfter=at+renewalRetryMs;
      const status=await refreshAppleReceiptCertificateStatus({issuer_b64:retained.receipt_issuer_b64,
       signer_b64:retained.receipt_signer_b64},nativeWindow,appleStatusFetch);
      const checked=nativeWindow.check();
      need(live() && Number.isSafeInteger(status.checkedAt) && status.checkedAt>=at && status.checkedAt<=checked &&
       Number.isSafeInteger(status.expiresAt) && status.expiresAt<=status.checkedAt+3_600_000);
      const refreshed=Math.min(certificateCeiling,status.expiresAt);
      need(refreshed>Math.max(checked,nativeEvidenceExpires));
      nativeEvidenceExpires=refreshed;
     }
    } else {
     // Initial enrollment requires the actual Apple certificate and signed host identity.
     const {minimum_bundle_version: _floor,...policy} = nativePolicy;
     const evidence = await verifyAppleAttestationEvidence(fromB64(input.native_attestation_b64,9216),transcript,
      challenge.native_key_id_b64,{...policy,bundle_version:release.build},nativeWindow,appleStatusFetch);
     need(evidence);
     certificateCeiling=evidence.expires;
     receiptCertificates=evidence.receiptCertificates;
     nativeEvidenceExpires=Math.min(evidence.expires,evidence.statusExpiresAt);
     nativeSPKI=evidence.public_key_spki_b64;
    }
   } finally { nativeWindow.close(); }
   need(counter!==null && live() && w.check()<Math.min(job.expires_at_ms,witness.expiresAt));
   const expiry = Math.min(original.expires_at_ms,nativeEvidenceExpires);
   const roleReceipt = canonical({version:1,state:"verified",role_operation_id:input.role_operation_id,offer_id:input.offer_id,
    apns_environment:release.environment,platform:release.platform,host_installation_id:challenge.host_installation_id,
    native_key_id_b64:challenge.native_key_id_b64,signed_environment_receipt_sha256:distribution,
    session_binding_sha256:original.session_binding_sha256,consent_generation:original.consent_generation,
    original_authorize_request_sha256:original.original_authorize_request_sha256,role_core_key_thumbprint:original.role_core_key_thumbprint,expires_at_ms:expiry});
   if(retained) {
    need(nativeCounter!==null && w.check()<expiry);
    const changed=`EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${retainedScope}
     AND role_operation_id=? AND offer_id=? AND native_assertion_claim_id=?)`;
    const changedArgs=[...binding,roleID,input.offer_id,claimID];
    const [,renewed]=await w.run(()=>db.batch([
     db.prepare(`UPDATE host_wake_ordinary_counters SET counter=?,claim_id=? WHERE apple_key_sha256=? AND counter=? AND claim_id=?
      AND ${activeWitness} AND ${exactClaim} AND EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${exactRetained})`)
      .bind(counter,claimID,pair.apple_key_sha256,pair.counter,pair.claim_id,...witnessGuard,distribution,...scope,claimID,
       ...snapshot,statusRetryAfter),
     db.prepare(`UPDATE ordinary_host_wake_role_jobs SET offer_id=?,consent_json=?,challenge_json=?,distribution_receipt_sha256=?,
      expires_at_ms=?,role_receipt_json=?,native_assertion_counter=?,native_assertion_claim_id=?,native_evidence_expires_at_ms=?
      WHERE ${exactRetained}
      AND ?>${nowSQL} AND ${activeWitness} AND ${exactClaim}
      AND EXISTS(SELECT 1 FROM host_wake_ordinary_counters WHERE apple_key_sha256=? AND counter=? AND claim_id=?)`)
      .bind(input.offer_id,canonical(original),job.challenge_json,distribution,expiry,roleReceipt,nativeCounter,claimID,
       nativeEvidenceExpires,...snapshot,statusRetryAfter,
       expiry,...witnessGuard,distribution,...scope,claimID,pair.apple_key_sha256,counter,claimID),
     db.prepare(`UPDATE ordinary_host_wake_targets SET state='withdrawn',token_ciphertext=NULL,token_nonce=NULL
      WHERE credential_id=? AND role_operation_id=? AND ${changed}
      AND (json_extract(witness_json,'$.session_binding_sha256') IS NOT ?
       OR json_extract(witness_json,'$.consent_generation') IS NOT ?
       OR json_extract(witness_json,'$.original_authorize_request_sha256') IS NOT ?
       OR json_extract(original_json,'$.selected_ha_origin_sha256') IS NOT ?)`)
      .bind(credential.id,roleID,...changedArgs,original.session_binding_sha256,original.consent_generation,
       original.original_authorize_request_sha256,challenge.selected_ha_origin_sha256),
     db.prepare(`DELETE FROM ordinary_host_wake_role_jobs WHERE ${jobScope} AND state='verifying' AND claim_id=? AND ${changed}`)
      .bind(...scope,claimID,...changedArgs),
    ]));
    need(renewed.meta.changes===1 && live() && w.check()<expiry);
    return Response.json(JSON.parse(roleReceipt),{headers});
   }
   need(receiptCertificates && Number.isSafeInteger(certificateCeiling) && Number.isSafeInteger(nativeEvidenceExpires) &&
    nativeEvidenceExpires>w.check() && receiptCertificates.issuer_b64 && receiptCertificates.signer_b64);
   const {issuer_b64,signer_b64}=receiptCertificates;
   const [, finished] = await w.run(() => db.batch([
    db.prepare(`UPDATE host_wake_ordinary_counters SET counter=?,claim_id=? WHERE apple_key_sha256=? AND counter=? AND claim_id=?
     AND ${activeWitness} AND ${exactClaim}`)
     .bind(counter,claimID,pair.apple_key_sha256,pair.counter,pair.claim_id,...witnessGuard,distribution,...scope,claimID),
    db.prepare(`UPDATE ordinary_host_wake_role_jobs SET state='verified',role_receipt_json=?,native_public_key_spki_b64=?,role_core_public_key_spki_b64=?,
     native_evidence_expires_at_ms=?,apple_evidence_expires_at_ms=?,receipt_issuer_b64=?,receipt_signer_b64=? WHERE ${jobScope} AND claim_id=?
     AND state='verifying' AND expires_at_ms>${nowSQL} AND ?>${nowSQL} AND ${activeWitness}
     AND EXISTS(SELECT 1 FROM host_wake_ordinary_counters WHERE apple_key_sha256=? AND counter=? AND claim_id=?)`)
     .bind(roleReceipt,nativeSPKI,witness.roleCoreSPKI,nativeEvidenceExpires,certificateCeiling,issuer_b64,signer_b64,
      ...scope,claimID,expiry,...witnessGuard,distribution,pair.apple_key_sha256,counter,claimID),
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

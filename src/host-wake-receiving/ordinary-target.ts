import {selectWakeDistribution,currentDistribution} from "./ordinary-cover-distribution";
import {base64Url, sha256Hex} from "../crypto";
import {authenticateInstallation} from "../native-push/installation-publisher";
import {readFirstKeyBody} from "../native-push/first-key-service";
import {widgetInstallationTarget} from "../native-push/installation-policy";
import {seal} from "../surface-push/crypto";
import {bytes, closed, hex, id} from "../surface-push/issuer-wire";
import {canonical, need} from "../surface-push/wire";
import {RequestWindow} from "../../coordinator/host-app-wake-receiving/request-window";
import {verifyNativeAssertionCrypto} from "../../coordinator/host-app-wake-receiving/native-assertion-crypto";
import {SERVER_PREFIX} from "../../coordinator/host-app-wake-receiving/server-wire";
import {TARGET_REQUEST_HASH_HEADER} from "../../coordinator/host-app-wake-receiving/target-transport";
import {checkNativeToken, decodeNativeChallenge, decodeNativeOriginal} from "../../coordinator/host-app-wake-receiving/wire";
import {decode as decodeCommand, VERSION} from "../../coordinator/host-app-wake/wire";
import {type OrdinaryHostWakeProvider} from "./ordinary-distribution";
import {resolveOrdinaryHostWakeWitness} from "./ordinary-paired-witness";

export const ordinaryTargetPrefix = "/v1/push/host-app-wake/enrollment/ordinary/target/";
const origin = "https://api.djconnect.dev";
const headers = {"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const sqlNow = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const targetScope = "credential_id=? AND role_operation_id=? AND purpose_id=?";
const roleScope = "credential_id=? AND credential_hash=? AND ha_install_id=? AND role_operation_id=? AND transport_operation_id=? AND pairing_generation=?";
const currentOrigin = `FROM ordinary_host_wake_origin_challenges
 WHERE credential_id=? AND role_operation_id=? AND witness_sha256=?
 AND json_extract(original_json,'$.selected_ha_origin_sha256')=?
 AND proof_counter IS NOT NULL AND proof_expires_at_ms>${sqlNow}`;
const exactOrigin = `EXISTS(SELECT 1 ${currentOrigin} AND challenge_id=?)`;
const verifiedRole = `state='verified' AND native_evidence_expires_at_ms>${sqlNow}`;
const exactRole = `${roleScope} AND ${verifiedRole} AND challenge_json=? AND consent_json=? AND role_receipt_json=?
 AND native_public_key_spki_b64=? AND role_core_public_key_spki_b64=? AND native_evidence_expires_at_ms=?`;

// All original fields except the new registration operation and its issue
// time must match, including the owner's immutable purpose and display end.
// The role and both witnesses must be issued after the old transport lease.
const previousLease = "json_extract(ordinary_host_wake_targets.challenge_json,'$.lease_expires_at_ms')";
const replaceExpiredLease = `ON CONFLICT(credential_id,role_operation_id,purpose_id) DO UPDATE SET
 register_operation_id=excluded.register_operation_id,original_json=excluded.original_json,witness_json=excluded.witness_json,
 challenge_json=excluded.challenge_json,challenge_expires_at_ms=excluded.challenge_expires_at_ms,
 paired_origin_challenge_id=excluded.paired_origin_challenge_id,state='pending',token_ciphertext=NULL,token_nonce=NULL
 WHERE state='registered' AND purpose_expires_at_ms>${sqlNow} AND purpose_expires_at_ms=excluded.purpose_expires_at_ms
 AND token_ciphertext IS NOT NULL AND token_nonce IS NOT NULL
 AND register_operation_id<>excluded.register_operation_id AND paired_origin_challenge_id<>excluded.paired_origin_challenge_id
 AND distribution_receipt_sha256=excluded.distribution_receipt_sha256
 AND json_type(challenge_json,'$.lease_expires_at_ms')='integer'
 AND ${previousLease}>json_extract(original_json,'$.original_wake_issued_at_ms') AND ${previousLease}<=${sqlNow}
 AND json_extract(excluded.challenge_json,'$.lease_expires_at_ms')>${sqlNow}
 AND json_extract(excluded.original_json,'$.original_wake_issued_at_ms')>=${previousLease}
 AND json_extract(excluded.witness_json,'$.issued_at_ms')>=${previousLease}
 AND json_extract(excluded.witness_json,'$.operation_id')<>json_extract(witness_json,'$.operation_id')
 AND json_remove(original_json,'$.operation_id','$.original_wake_issued_at_ms')
    =json_remove(excluded.original_json,'$.operation_id','$.original_wake_issued_at_ms')
 AND json_remove(witness_json,'$.operation_id','$.issued_at_ms','$.expires_at_ms')
    =json_remove(excluded.witness_json,'$.operation_id','$.issued_at_ms','$.expires_at_ms')
 AND EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs r
    WHERE r.credential_id=ordinary_host_wake_targets.credential_id AND r.role_operation_id=ordinary_host_wake_targets.role_operation_id
    AND r.state='verified' AND json_type(r.challenge_json,'$.resume')='true'
    AND json_extract(r.challenge_json,'$.selected_ha_origin_sha256')=json_extract(excluded.original_json,'$.selected_ha_origin_sha256')
    AND json_extract(r.consent_json,'$.issued_at_ms')>=${previousLease}
    AND json_extract(r.consent_json,'$.operation_id')<>json_extract(ordinary_host_wake_targets.witness_json,'$.operation_id'))`;

interface RoleRow {
 challenge_json:string; consent_json:string; role_receipt_json:string; native_assertion_counter:number;
 native_evidence_expires_at_ms:number; native_public_key_spki_b64:string; role_core_public_key_spki_b64:string;
}
type Distribution = Awaited<ReturnType<typeof selectWakeDistribution>>;
type Witness = Awaited<ReturnType<typeof resolveOrdinaryHostWakeWitness>>;
type Providers = Readonly<Partial<Record<Distribution["environment"], OrdinaryHostWakeProvider>>>;
interface TargetRow {
 challenge_json:string; challenge_expires_at_ms:number; original_json:string; witness_json:string;
 distribution_receipt_sha256:string; paired_origin_challenge_id:string | null;
}

export function ordinaryTargetSigningBytes(challenge:unknown, original:unknown, witness:unknown): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-HOST-WAKE-ORDINARY-TARGET-V1","POST",ordinaryTargetPrefix+"confirm",challenge,original,witness,
 ])));
}
function standard(value:unknown, maximum:number): Uint8Array<ArrayBuffer> {
 need(typeof value === "string" && value.length <= Math.ceil(maximum/3)*4);
 const raw = atob(value);
 need(raw.length > 0 && raw.length <= maximum && btoa(raw) === value);
 return Uint8Array.from(raw,char => char.charCodeAt(0));
}

async function deriveTargetPolicies(
 role: RoleRow, roleOperationID: string, witness: Witness, release: Distribution, providers: Providers, window: RequestWindow,
) {
 const recorded = JSON.parse(role.role_receipt_json);
 const admitted = JSON.parse(role.challenge_json);
 const enrolling = JSON.parse(role.consent_json);
 const scope = witness.original;
 closed(recorded, ["version", "state", "role_operation_id", "offer_id", "apns_environment", "platform",
  "host_installation_id", "native_key_id_b64", "signed_environment_receipt_sha256", "session_binding_sha256",
  "consent_generation", "original_authorize_request_sha256", "role_core_key_thumbprint", "expires_at_ms"]);
 need(recorded.version === 1 && recorded.state === "verified" && recorded.role_operation_id === roleOperationID &&
  recorded.offer_id === admitted.offer_id && recorded.apns_environment === release.environment &&
  recorded.apns_environment === admitted.apns_environment && recorded.platform === release.platform &&
  recorded.platform === admitted.platform && admitted.host_bundle_id === release.bundle &&
  recorded.host_installation_id === admitted.host_installation_id &&
  recorded.native_key_id_b64 === admitted.native_key_id_b64 &&
  recorded.signed_environment_receipt_sha256 === admitted.signed_environment_receipt_sha256 &&
  recorded.session_binding_sha256 === scope.session_binding_sha256 && recorded.consent_generation === scope.consent_generation &&
  recorded.original_authorize_request_sha256 === scope.original_authorize_request_sha256 &&
  recorded.role_core_key_thumbprint === scope.role_core_key_thumbprint &&
  enrolling.transport_operation_id === scope.transport_operation_id && enrolling.operation_id !== scope.operation_id &&
  enrolling.issued_at_ms <= scope.issued_at_ms &&
  enrolling.session_binding_sha256 === scope.session_binding_sha256 && enrolling.consent_generation === scope.consent_generation &&
  enrolling.original_authorize_request_sha256 === scope.original_authorize_request_sha256);
 id(recorded.host_installation_id);
 need(typeof recorded.expires_at_ms === "number" && Number.isSafeInteger(recorded.expires_at_ms));
 const expiresAt = Math.min(recorded.expires_at_ms, witness.expiresAt, role.native_evidence_expires_at_ms);
 need(window.check() < expiresAt);
 const policy = widgetInstallationTarget("ios", release.environment)?.apple;
 const provider = providers[release.environment];
 need(policy && provider && provider.environment === release.environment && provider.topic === release.bundle &&
  provider.APNS_TEAM_ID === release.team && /^[A-Z0-9]{10}$/.test(provider.APNS_KEY_ID));
 const identity = await window.run(() => sha256Hex(canonical([
  "DJC-ORDINARY-HOST-WAKE-IDENTITY-POLICY-V1", witness.credentialID, witness.installationID,
  scope.transport_operation_id, witness.pairingGeneration, roleOperationID, recorded.host_installation_id,
  recorded.native_key_id_b64, role.native_public_key_spki_b64, scope.role_core_key_thumbprint,
  release.platform, release.team, release.bundle, release.environment, policy.app_identifier, policy.launch_validation_category_b64,
 ])));
 const deployment = await window.run(() => sha256Hex(canonical([
  "DJC-ORDINARY-HOST-WAKE-DEPLOYMENT-POLICY-V1", identity, release.distribution, release.build,
  release.signedArtifactSha256, release.signedEnvironmentReceiptSha256, provider.environment,
  provider.APNS_TEAM_ID, provider.topic, provider.APNS_KEY_ID,
 ])));
 return {identity, deployment, expiresAt, admitted};
}

/** Candidate private target registration over the existing authenticated Core
 * outbound connection. Only the already verified SDK key can bind token bytes.
 * This handler never sends APNs and has no default mount. */
export function createOrdinaryTargetHttp(db:D1Database, encryptionKey:() => string,
 current:() => boolean, providers:Providers, now = Date.now, catalog?:string) {
 const currentWitness = `EXISTS(SELECT 1 FROM host_wake_ordinary_witnesses w
 JOIN native_paired_transport_originals p ON p.credential_id=w.credential_id AND p.operation_id=w.transport_operation_id
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash
 JOIN host_wake_ordinary_counters c ON c.apple_key_sha256=p.apple_key_sha256 AND c.counter=w.assertion_counter AND c.claim_id=w.claim_id
 WHERE t.disabled=0 AND p.retired=0 AND p.distribution_receipt_sha256 IS NOT NULL AND p.evidence_expires_at_ms>${sqlNow} AND p.credential_id=? AND p.credential_hash=?
 AND p.ha_install_id=? AND w.transport_operation_id=? AND w.operation_id=? AND w.paired_transport_sha256=?
 AND w.original_json=? AND w.assertion_counter=? AND w.state='verified' AND w.expires_at_ms>${sqlNow}
 AND NOT EXISTS(SELECT 1 FROM host_wake_ordinary_withdrawals v WHERE v.credential_id=p.credential_id
  AND v.transport_operation_id=p.operation_id AND v.consent_generation=w.consent_generation AND v.expires_at_ms>${sqlNow})
 AND ${currentDistribution(catalog)})`;
 return async (request:Request):Promise<Response|undefined> => {
  const path = new URL(request.url).pathname;
  if (!path.startsWith(ordinaryTargetPrefix)) return undefined;
  const action = path.slice(ordinaryTargetPrefix.length);
  let window:RequestWindow|undefined;
  try {
   need(request.method === "POST" && (action === "policy" || action === "challenge" || action === "confirm") && request.url === origin+path &&
    !request.headers.has("origin") && !request.headers.has("cookie"));
   const w = new RequestWindow(now,request.signal);
   window = w;
   const live = () => current() && !w.signal.aborted;
   const credential = await authenticateInstallation(request,db,live);
   const input = await w.run(() => readFirstKeyBody(request,15_360,true));
   const retainSession = input !== null && typeof input === "object" && Object.hasOwn(input,"retain_session");
   closed(input,["version","role_operation_id","current_witness",...(action === "policy" ?
    ["origin_challenge_id","selected_ha_origin_sha256"] : ["native_original", ...(action === "challenge" ? [] :
     ["challenge_id","command","core_signature_b64url","native_assertion_b64"]),...(retainSession ? ["retain_session"] : [])])]);
   need(input.version === 1 && (!retainSession || input.retain_session === true) && live()); id(input.role_operation_id);
   const roleOperationID = input.role_operation_id;
   const witness = await w.run(() => resolveOrdinaryHostWakeWitness(db,request,input.current_witness,live,now));
   const distribution = await w.run(() => selectWakeDistribution(db,witness,now,w.signal,catalog));
   const scope = witness.original;
   const principal = [credential.id,credential.token_hash,credential.ha_install_id];
   const witnessJson = canonical(scope);
   const roleIdentity = [...principal,roleOperationID,scope.transport_operation_id,witness.pairingGeneration];
   const witnessGuard = [...principal,scope.transport_operation_id,scope.operation_id,witness.scopeDigest,witnessJson,
    witness.assertionCounter,distribution.signedEnvironmentReceiptSha256];
   const witnessDigest = await w.run(() => sha256Hex(witnessJson));
   const role = await w.run(() => db.prepare(`SELECT challenge_json,consent_json,role_receipt_json,
    native_assertion_counter,native_evidence_expires_at_ms,native_public_key_spki_b64,role_core_public_key_spki_b64
    FROM ordinary_host_wake_role_jobs WHERE ${roleScope} AND ${verifiedRole}`)
    .bind(...roleIdentity).first<RoleRow>());
   need(role && witness.credentialID===credential.id && witness.installationID===credential.ha_install_id &&
    role.role_core_public_key_spki_b64===witness.roleCoreSPKI && live());
   const exactRoleValues = [...roleIdentity,role.challenge_json,role.consent_json,role.role_receipt_json,
    role.native_public_key_spki_b64,role.role_core_public_key_spki_b64,role.native_evidence_expires_at_ms];
   const policies = await deriveTargetPolicies(role,roleOperationID,witness,distribution,providers,w);
   const {admitted} = policies;
   if (action === "policy") {
    id(input.origin_challenge_id); hex(input.selected_ha_origin_sha256);
    const proof = await w.run(() => db.prepare(`SELECT proof_expires_at_ms ${currentOrigin} AND challenge_id=?
     AND ${currentWitness} AND EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${exactRole})`)
     .bind(credential.id,roleOperationID,witnessDigest,input.selected_ha_origin_sha256,input.origin_challenge_id,
      ...witnessGuard,...exactRoleValues)
     .first<{proof_expires_at_ms:number}>());
    need(proof && live());
    const expires = Math.min(proof.proof_expires_at_ms,policies.expiresAt);
    need(w.check()<expires);
    return Response.json({version:1,state:"qualified",role_operation_id:roleOperationID,origin_challenge_id:input.origin_challenge_id,
     current_witness_sha256:witnessDigest,selected_ha_origin_sha256:input.selected_ha_origin_sha256,
     identity_policy_sha256:policies.identity,deployment_policy_sha256:policies.deployment,expires_at_ms:expires},{headers});
   }
   const original = decodeNativeOriginal(input.native_original);
   const nativeJson = canonical(original);
   const targetIdentity = [credential.id,roleOperationID,original.core_purpose_id];
   const originScope = [credential.id,roleOperationID,witnessDigest,original.selected_ha_origin_sha256];
   need(original.identity_policy_sha256===policies.identity && original.deployment_policy_sha256===policies.deployment);
   need(original.native_key_id_b64===admitted.native_key_id_b64 &&
    original.target.installation_id===admitted.host_installation_id && original.target.host_bundle_id===distribution.bundle &&
    original.platform===distribution.platform && original.platform===admitted.platform &&
    original.apns_environment===distribution.environment && original.apns_environment===admitted.apns_environment);
   const at = w.check();
   const purposeEnd = original.original_wake_expires_at_ms;
   const leaseEnd = retainSession ? Math.min(purposeEnd,witness.pairedEvidenceExpiresAt,role.native_evidence_expires_at_ms) : null;
   need(original.original_wake_issued_at_ms<=at && at<purposeEnd);
   if (action === "challenge") {
    const originProof = await w.run(() => db.prepare(`SELECT challenge_id,proof_expires_at_ms ${currentOrigin}
     ORDER BY proof_counter DESC LIMIT 1`).bind(...originScope).first<{challenge_id:string;proof_expires_at_ms:number}>());
    need(originProof && live());
    const challenge = {challenge_id:crypto.randomUUID(),nonce_b64url:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
     captured_at_ms:at,expires_at_ms:Math.min(policies.expiresAt,purposeEnd,originProof.proof_expires_at_ms,at+5000)};
    decodeNativeChallenge(challenge,original);
    const proposed = canonical(leaseEnd === null ? challenge : {...challenge,lease_expires_at_ms:leaseEnd});
    const result = await w.run(() => db.prepare(`INSERT INTO ordinary_host_wake_targets
     (credential_id,role_operation_id,purpose_id,register_operation_id,original_json,witness_json,challenge_json,
      distribution_receipt_sha256,challenge_expires_at_ms,purpose_expires_at_ms,paired_origin_challenge_id,state)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,'pending' WHERE ${currentWitness} AND ${exactOrigin}
      AND EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${exactRole})
      AND ?>${sqlNow} AND (SELECT count(*) FROM ordinary_host_wake_targets
       WHERE credential_id=? AND role_operation_id=? AND purpose_id<>? AND purpose_expires_at_ms>${sqlNow})<64
     ${replaceExpiredLease} RETURNING challenge_json`)
     .bind(...targetIdentity,original.operation_id,nativeJson,witnessJson,proposed,distribution.signedEnvironmentReceiptSha256,
      challenge.expires_at_ms,purposeEnd,originProof.challenge_id,...witnessGuard,...originScope,originProof.challenge_id,
      ...exactRoleValues,challenge.expires_at_ms,...targetIdentity)
     .first<{challenge_json:string}>());
    need(result && live() && w.check()<challenge.expires_at_ms);
    return new Response(proposed,{headers:{...headers,"content-type":"application/json"}});
   }
   const job = await w.run(() => db.prepare(`SELECT challenge_json,challenge_expires_at_ms,original_json,witness_json,
    distribution_receipt_sha256,paired_origin_challenge_id FROM ordinary_host_wake_targets WHERE ${targetScope} AND state='pending' AND challenge_expires_at_ms>${sqlNow}`)
    .bind(...targetIdentity).first<TargetRow>());
   need(job && job.paired_origin_challenge_id && job.original_json===nativeJson && job.witness_json===witnessJson &&
    job.distribution_receipt_sha256===distribution.signedEnvironmentReceiptSha256);
   const originChallengeID = job.paired_origin_challenge_id;
   const pairedOrigin = [...originScope,originChallengeID];
   const {lease_expires_at_ms:retainedLeaseEnd,...originalChallenge} = JSON.parse(job.challenge_json);
   const challenge = decodeNativeChallenge(originalChallenge,original);
   need(retainedLeaseEnd === (leaseEnd ?? undefined));
   need(input.challenge_id===challenge.challenge_id && typeof input.core_signature_b64url==="string" &&
    w.check()<Math.min(challenge.expires_at_ms,policies.expiresAt));
   const command = decodeCommand("register",input.command);
   need(command.purpose_id===original.core_purpose_id && command.operation_id===original.operation_id &&
    command.generation===original.generation && command.revision===original.revision && command.apns_environment===original.apns_environment &&
    canonical(command.target)===canonical(original.target) && command.apns_token);
   const tokenBytes = Uint8Array.from(command.apns_token.match(/../g)!,part => Number.parseInt(part,16));
   try { await w.run(() => checkNativeToken(original,tokenBytes)); }
   finally { tokenBytes.fill(0); }
   const transcript = ordinaryTargetSigningBytes(leaseEnd === null ? challenge : {...challenge,lease_expires_at_ms:leaseEnd},original,scope);
   const core = await w.run(() => crypto.subtle.importKey("spki",standard(role.role_core_public_key_spki_b64,91),
    {name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
   const signature = bytes(input.core_signature_b64url,64);
   need(await w.run(() => crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},core,signature,transcript)));
   const policy = widgetInstallationTarget("ios",distribution.environment)?.apple;
   need(policy && live());
   const counter = await verifyNativeAssertionCrypto(standard(input.native_assertion_b64,2048),transcript,
    {public_key_spki_b64:role.native_public_key_spki_b64,native_key_id_b64:original.native_key_id_b64,counter:role.native_assertion_counter},
    {profile:"host_wake_apple_assertion_properties_v2",app_identifier:policy.app_identifier,bundle_version:distribution.build,
     launch_validation_category_b64:policy.launch_validation_category_b64},w);
   need(counter!==null && live() && w.check()<challenge.expires_at_ms);
   const sealed = await w.run(() => seal(command.apns_token!,encryptionKey(),ordinaryTargetAAD(credential.id,roleOperationID,nativeJson,originChallengeID)));
   need(live() && w.check()<challenge.expires_at_ms);
   const pending = `EXISTS(SELECT 1 FROM ordinary_host_wake_targets WHERE ${targetScope} AND state='pending'
    AND challenge_json=? AND original_json=? AND witness_json=? AND paired_origin_challenge_id=?
    AND challenge_expires_at_ms>${sqlNow})`;
   const targetGuard = [...targetIdentity,job.challenge_json,nativeJson,witnessJson,originChallengeID];
   const claim = crypto.randomUUID();
   const requestHash = await w.run(() => sha256Hex(canonical(["DJC-HOST-WAKE-API-REQUEST-V1","POST",SERVER_PREFIX+"register",command])));
   const [,write] = await w.run(() => db.batch([
    db.prepare(`UPDATE ordinary_host_wake_role_jobs SET native_assertion_counter=?,native_assertion_claim_id=? WHERE ${exactRole}
     AND native_assertion_counter=? AND ${currentWitness} AND ${exactOrigin} AND ${pending}`)
     .bind(counter,claim,...exactRoleValues,role.native_assertion_counter,...witnessGuard,...pairedOrigin,...targetGuard),
    db.prepare(`UPDATE ordinary_host_wake_targets SET state='registered',token_ciphertext=?,token_nonce=?
     WHERE ${targetScope} AND state='pending' AND challenge_json=? AND original_json=? AND witness_json=? AND paired_origin_challenge_id=?
     AND challenge_expires_at_ms>${sqlNow} AND ${currentWitness} AND ${exactOrigin}
     AND EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs WHERE ${exactRole}
      AND native_assertion_counter=? AND native_assertion_claim_id=?)`)
     .bind(sealed.ciphertext,sealed.nonce,...targetGuard,...witnessGuard,...pairedOrigin,...exactRoleValues,counter,claim),
   ]));
   need(write.meta.changes===1 && live());
   return Response.json({version:VERSION,purpose_id:original.core_purpose_id,operation_id:original.operation_id,state:"registered",
    generation:original.generation,revision:original.revision,expires_at_ms:purposeEnd,transport_expires_at_ms:leaseEnd,
    operation_state:"registered",provider_status:null},{headers:{...headers,[TARGET_REQUEST_HASH_HEADER]:requestHash}});
  } catch {
   return Response.json({error:"host_wake_ordinary_target_unavailable"},{status:503,headers});
  } finally { window?.close(); }
 };
}

export function ordinaryTargetAAD(credentialID:string,roleOperationID:string,originalJSON:string,originChallengeID:string):string {
 return canonical(["DJC-HOST-WAKE-ORDINARY-TARGET-TOKEN-V2",credentialID,roleOperationID,originalJSON,originChallengeID]);
}

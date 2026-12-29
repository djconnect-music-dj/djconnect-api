import {activityDistributions,selectActivityDistribution} from "./ordinary-dispatch-support";
import { base64Url, sha256Hex } from "../crypto";
import { authenticateInstallation } from "../native-push/installation-publisher";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { widgetInstallationTarget } from "../native-push/installation-policy";
import { ACTIVITY_PLAYBACK_SCOPE, pairedMobileReleaseEligibilitySQL } from "../host-wake-receiving/ordinary-distribution";
import { seal } from "../surface-push/crypto";
import { bytes, closed } from "../surface-push/issuer-wire";
import { canonical, need, parseStrictJson } from "../surface-push/wire";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
import { verifyNativeAssertionCrypto } from "../../coordinator/host-app-wake-receiving/native-assertion-crypto";
import { nativeTokenSha256 } from "../../coordinator/host-app-wake-receiving/wire";
import { ACTIVITY_ROLE, ACTIVITY_TARGET_PREFIX, activityTargetFirstWithdrawalSigningBytes, activityTargetSigningBytes, decodeActivityTargetOriginal,
 type ActivityTargetChallenge, type ActivityTargetOriginal } from "./ordinary-target-wire";

const origin = "https://api.djconnect.dev";
const headers = {"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const sqlNow = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const pairedScope = "p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=?";
const livePair = `p.retired=0 AND p.receipt_json IS NOT NULL AND p.evidence_expires_at_ms>${sqlNow} AND t.disabled=0 AND p.distribution_receipt_sha256 IS NOT NULL`;
const pairJoin = `FROM native_paired_transport_originals p JOIN install_tokens t
 ON t.id=p.credential_id AND t.token_hash=p.credential_hash AND t.ha_install_id=p.ha_install_id`;
const samePair = (requireCurrentDistribution: boolean, authority?:string) => `EXISTS(SELECT 1 ${pairJoin} WHERE ${pairedScope} AND ${livePair}
 ${requireCurrentDistribution ? "AND " + pairedMobileReleaseEligibilitySQL(authority) : ""}
 AND p.original_json=? AND p.receipt_json=? AND p.core_public_spki=? AND p.apple_key_sha256=?)`;
const roleScope = "credential_id=? AND transport_operation_id=?";
const targetScope = roleScope+" AND activity_id=?";
const attemptScope = roleScope+" AND operation_id=?";
const eligibleDistribution = (authority?:string) => `EXISTS(SELECT 1 FROM ${activityDistributions(authority)} d
 WHERE d.signed_receipt_sha256=? AND d.receipt_json=? AND d.retired=0 AND
 (d.project_platform IS NULL OR d.project_expires_at>=?))`;
const openAttempt = `EXISTS(SELECT 1 FROM ordinary_activity_target_attempts WHERE ${attemptScope}
 AND original_json=? AND challenge_json=? AND deadline_ms>${sqlNow})`;
const notClosed = `NOT EXISTS(SELECT 1 FROM ordinary_activity_consent_withdrawals WHERE ${roleScope} AND consent_generation=?)
 AND NOT EXISTS(SELECT 1 FROM ordinary_activity_end_attempts WHERE ${targetScope} AND state<>'pending')
 AND NOT EXISTS(SELECT 1 FROM ordinary_activity_predecessor_retirements WHERE credential_id=? AND pair_binding=?
  AND session_binding_sha256=? AND authorize_request_sha256=?)`;
const replaceableTarget = `((? IS NULL AND NOT EXISTS(SELECT 1 FROM ordinary_activity_targets WHERE ${targetScope}))
 OR EXISTS(SELECT 1 FROM ordinary_activity_targets WHERE ${targetScope} AND registration_operation_id=? AND immutable_scope_json=?))`;

interface PairRow {
 original_json:string; receipt_json:string; core_public_spki:string; apple_key_sha256:string;
 evidence_expires_at_ms:number; pairing_generation:string; pair_binding:string;
}
interface RoleRow { role_core_public_key_spki_b64:string; role_core_key_thumbprint:string; apple_key_sha256:string; apple_counter:number }
interface Attempt { original_json:string; challenge_json:string; deadline_ms:number }

function canonicalStandardBase64(value:unknown,maximum:number):Uint8Array<ArrayBuffer> {
 need(typeof value==="string" && value.length<=Math.ceil(maximum/3)*4);
 const raw = atob(value);
 need(raw.length>0 && raw.length<=maximum && btoa(raw)===value);
 return Uint8Array.from(raw,char=>char.charCodeAt(0));
}
async function proveCore(spki:Uint8Array<ArrayBuffer>,signature:unknown,data:Uint8Array<ArrayBuffer>,window:RequestWindow) {
 need(spki.length===91 && typeof signature==="string");
 const key = await window.run(()=>crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
 const proof = bytes(signature,64);
 need(await window.run(()=>crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,proof,data)));
}
async function spkiDigest(key:Uint8Array<ArrayBuffer>):Promise<string> {
 return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",key)),byte=>byte.toString(16).padStart(2,"0")).join("");
}

export function activityTargetTokenAAD(credentialID:string,originalJSON:string):string {
 return canonical(["DJC-ORDINARY-ACTIVITY-TOKEN-V1",credentialID,originalJSON]);
}
function immutableScope(original:ActivityTargetOriginal):string {
 const {operation_id:_operation,expected_registration_operation_id:_expected,issued_at_ms:_issued,expires_at_ms:_expiry,
  native_token_sha256:_token,...scope} = original;
 return canonical(scope);
}
function decodeAttributes(value:unknown,expectedPresentation:string):Uint8Array<ArrayBuffer> {
 need(typeof value==="string" && value.length<=1366 && /^[A-Za-z0-9_-]+$/.test(value));
 const raw = atob(value.replaceAll("-","+").replaceAll("_","/"));
 const data = Uint8Array.from(raw,char=>char.charCodeAt(0));
 need(data.length<=1024 && base64Url(data.buffer)===value);
 const attributes = parseStrictJson(new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(data));
 closed(attributes,["presentationID"]);
 need(attributes.presentationID===expectedPresentation);
 return data;
}

/** Binds one real per-ActivityKit token to the exact active ordinary pair and
 * its separately signed Activity/Session/consent. No APNs send occurs here. */
export function createOrdinaryActivityTargetHttp(db:D1Database,encryptionKey:()=>string,current:()=>boolean,
 admitRealm:(platform:"ios"|"ipados",environment:"sandbox"|"production",window:RequestWindow)=>Promise<void>,now=Date.now,authority?:string) {
 return async (request:Request):Promise<Response|undefined> => {
  const path = new URL(request.url).pathname;
  if (!path.startsWith(ACTIVITY_TARGET_PREFIX)) return undefined;
  const action = path.slice(ACTIVITY_TARGET_PREFIX.length);
  let window:RequestWindow|undefined;
  try {
   need(request.method==="POST" && (action==="challenge" || action==="confirm" || action==="withdraw-first") && request.url===origin+path &&
    !request.headers.has("origin") && !request.headers.has("cookie"));
   const w = new RequestWindow(now,request.signal);
   window = w;
   const live = ()=>current() && !w.signal.aborted;
   const credential = await authenticateInstallation(request,db,live);
   const input = await w.run(()=>readFirstKeyBody(request,action==="challenge" ? 4096 : 16_384,true));
   need(input!==null && typeof input==="object" && !Array.isArray(input));
   const original = decodeActivityTargetOriginal(action==="challenge" ? input : (input as Record<string,unknown>).original,w.check());
   const originalJSON = canonical(original);
   const identity = [credential.id,original.transport_operation_id];
   const attempt = [...identity,original.operation_id];
   const target = [...identity,original.activity_id];
   const targetState = [original.expected_registration_operation_id,...target,...target,original.expected_registration_operation_id,immutableScope(original)];
   const pairIdentity = [credential.id,credential.token_hash,credential.ha_install_id,original.transport_operation_id];
   const pair = await w.run(()=>db.prepare(`SELECT p.original_json,p.receipt_json,p.core_public_spki,p.apple_key_sha256,
    p.pairing_generation,p.pair_binding,p.evidence_expires_at_ms ${pairJoin} WHERE ${pairedScope} AND ${livePair}
    ${action!=="withdraw-first" ? "AND " + pairedMobileReleaseEligibilitySQL(authority) : ""}`)
    .bind(...pairIdentity).first<PairRow>());
   need(pair && live());
   const closure = [...identity,original.consent_generation,...target,credential.id,pair.pair_binding,
    original.session_binding_sha256,original.original_authorize_request_sha256];
   const paired = JSON.parse(pair.original_json);
   const receipt = JSON.parse(pair.receipt_json);
   need(paired.owner_binding===original.owner_binding_sha256 && paired.device_binding===original.device_binding_sha256 &&
    paired.core_key_thumbprint!==original.role_core_key_thumbprint && receipt.version===1 && receipt.state==="registered" &&
    receipt.audience==="djconnect-installation-paired-transport" && receipt.install_credential_id===credential.id &&
    receipt.ha_install_id===credential.ha_install_id && receipt.operation_id===original.transport_operation_id &&
    receipt.client_type==="ios" && receipt.apns_environment===original.apns_environment && receipt.pairing_generation===pair.pairing_generation &&
    receipt.core_key_thumbprint===paired.core_key_thumbprint && receipt.evidence_expires_at_ms===pair.evidence_expires_at_ms);
   const pairGuard = [...pairIdentity,pair.original_json,pair.receipt_json,pair.core_public_spki,pair.apple_key_sha256];
   const role = await w.run(()=>db.prepare(`SELECT role_core_public_key_spki_b64,role_core_key_thumbprint,apple_key_sha256,apple_counter
    FROM ordinary_activity_roles WHERE ${roleScope}`).bind(...identity).first<RoleRow>());
   need(!role || (role.role_core_key_thumbprint===original.role_core_key_thumbprint && role.apple_key_sha256===pair.apple_key_sha256));
   const originalHash = await w.run(()=>sha256Hex(originalJSON));
   if (action==="withdraw-first") {
    closed(input,["version","original","challenge_id","role_core_public_key_spki_b64","role_core_signature_b64url","neutral_core_signature_b64url"]);
    need(input.version===1);
    const pending = await w.run(()=>db.prepare(`SELECT original_json,challenge_json,deadline_ms FROM ordinary_activity_target_attempts
     WHERE ${attemptScope} AND deadline_ms>${sqlNow}`).bind(...attempt).first<Attempt>());
    need(pending?.original_json===originalJSON && live());
    const challenge = JSON.parse(pending.challenge_json) as ActivityTargetChallenge;
    need(challenge.first_role===true && challenge.challenge_id===input.challenge_id && challenge.original_sha256===originalHash &&
     challenge.deadline_ms===pending.deadline_ms && w.check()<challenge.deadline_ms);
    const candidateKey=canonicalStandardBase64(input.role_core_public_key_spki_b64,91);
    const pairedKey=canonicalStandardBase64(pair.core_public_spki,91);
    need(await w.run(()=>spkiDigest(candidateKey))===original.role_core_key_thumbprint &&
     await w.run(()=>spkiDigest(pairedKey))===paired.core_key_thumbprint);
    await proveCore(candidateKey,input.role_core_signature_b64url,activityTargetFirstWithdrawalSigningBytes(challenge,original,"candidate_role"),w);
    await proveCore(pairedKey,input.neutral_core_signature_b64url,activityTargetFirstWithdrawalSigningBytes(challenge,original,"paired_transport"),w);
    need(live() && w.check()<pending.deadline_ms);
    const generation=[...identity,original.consent_generation];
    const [withdrawn]=await w.run(()=>db.batch([
     db.prepare(`INSERT INTO ordinary_activity_consent_withdrawals(credential_id,transport_operation_id,consent_generation)
      SELECT ?,?,? WHERE ${samePair(false)} AND ${openAttempt}
      ON CONFLICT(credential_id,transport_operation_id,consent_generation) DO UPDATE SET consent_generation=excluded.consent_generation`)
      .bind(...generation,...pairGuard,...attempt,originalJSON,pending.challenge_json),
     db.prepare(`DELETE FROM ordinary_activity_targets WHERE ${roleScope} AND consent_generation=?
      AND EXISTS(SELECT 1 FROM ordinary_activity_consent_withdrawals WHERE ${roleScope} AND consent_generation=?)`)
      .bind(...generation,...generation),
    ]));
    need(withdrawn.meta.changes===1 && live());
    return Response.json({version:1,state:"withdrawn",consent_generation:original.consent_generation},{headers});
   }
   await admitRealm(original.platform,original.apns_environment,w);
   need(live());

   if (action==="challenge") {
    const challenge:ActivityTargetChallenge = {version:1,challenge_id:crypto.randomUUID(),
     nonce_b64url:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),first_role:!role,original_sha256:originalHash,
     deadline_ms:Math.min(w.check()+5000,original.expires_at_ms,pair.evidence_expires_at_ms)};
    const [,created] = await w.run(()=>db.batch([
     db.prepare(`DELETE FROM ordinary_activity_target_attempts WHERE ${roleScope} AND deadline_ms<=${sqlNow} AND ${samePair(true,authority)}`)
      .bind(...identity,...pairGuard),
     db.prepare(`INSERT INTO ordinary_activity_target_attempts
     (credential_id,transport_operation_id,operation_id,original_json,challenge_json,deadline_ms)
     SELECT ?,?,?,?,?,? WHERE ${samePair(true,authority)} AND ?>${sqlNow} AND ${replaceableTarget} AND ${notClosed}
     AND (SELECT count(*) FROM ordinary_activity_target_attempts WHERE ${roleScope} AND deadline_ms>${sqlNow})<8
     ON CONFLICT DO NOTHING`)
     .bind(...attempt,originalJSON,canonical(challenge),challenge.deadline_ms,...pairGuard,challenge.deadline_ms,...targetState,...closure,...identity),
    ]));
    need(created.meta.changes===1 && live() && w.check()<challenge.deadline_ms);
    return Response.json(challenge,{headers});
   }

   const pending = await w.run(()=>db.prepare(`SELECT original_json,challenge_json,deadline_ms FROM ordinary_activity_target_attempts
    WHERE ${attemptScope} AND deadline_ms>${sqlNow}`).bind(...attempt).first<Attempt>());
   need(pending?.original_json===originalJSON && live());
   const challenge = JSON.parse(pending.challenge_json) as ActivityTargetChallenge;
   closed(input,["version","original","challenge_id","role_core_public_key_spki_b64","role_core_signature_b64url","apple_proof",
    "attributes_utf8_b64u","apns_token",...(challenge.first_role ? ["neutral_core_signature_b64url"] : [])]);
   need(input.version===1 && challenge.first_role===!role && challenge.challenge_id===input.challenge_id &&
    challenge.original_sha256===originalHash && challenge.deadline_ms===pending.deadline_ms && w.check()<challenge.deadline_ms);
   const key = canonicalStandardBase64(input.role_core_public_key_spki_b64,91);
   need(await w.run(()=>spkiDigest(key))===original.role_core_key_thumbprint &&
    (!role || role.role_core_public_key_spki_b64===input.role_core_public_key_spki_b64));
   const data = activityTargetSigningBytes(challenge,original,"activity_role_and_device");
   await proveCore(key,input.role_core_signature_b64url,data,w);
   if (challenge.first_role) {
    const pairedKey = canonicalStandardBase64(pair.core_public_spki,91);
    need(await w.run(()=>spkiDigest(pairedKey))===paired.core_key_thumbprint);
    await proveCore(pairedKey,input.neutral_core_signature_b64url,activityTargetSigningBytes(challenge,original,"first_role_transport_possession"),w);
   }

   const proof=input.apple_proof; closed(proof,["key_id_b64","public_key_spki_b64","assertion_b64","bundle_version"]);
   const appPolicy = widgetInstallationTarget("ios",original.apns_environment)?.apple;
   need(appPolicy && typeof proof.bundle_version==="string" && typeof proof.key_id_b64==="string" &&
    typeof proof.public_key_spki_b64==="string" && canonicalStandardBase64(proof.key_id_b64,32).length===32 &&
    canonicalStandardBase64(proof.public_key_spki_b64,91).length===91 &&
    await w.run(()=>sha256Hex(String(proof.key_id_b64)))===pair.apple_key_sha256);
   const build = proof.bundle_version;
   const counter = await verifyNativeAssertionCrypto(canonicalStandardBase64(proof.assertion_b64,2048),data,
    {native_key_id_b64:proof.key_id_b64,public_key_spki_b64:proof.public_key_spki_b64,counter:role?.apple_counter??0},
    {profile:"host_wake_apple_assertion_properties_v2",app_identifier:appPolicy.app_identifier,bundle_version:build,
     launch_validation_category_b64:appPolicy.launch_validation_category_b64},w);
   need(counter!==null && live());
   const release = await w.run(()=>selectActivityDistribution(db,original,build,original.original_activity_expires_at_ms,w.signal,now,authority));
   need(original.update_scope===undefined || (original.update_scope===ACTIVITY_PLAYBACK_SCOPE
    ? release.activitykitPlaybackUpdateScope===original.update_scope : release.activitykitUpdateScope===original.update_scope));
   const attributes = decodeAttributes(input.attributes_utf8_b64u,original.presentation_id);
   need(await w.run(()=>spkiDigest(attributes))===original.attributes_utf8_sha256 &&
    typeof input.apns_token==="string" && /^(?:[a-f0-9]{2}){16,2048}$/.test(input.apns_token));
   const token = input.apns_token;
   const tokenBytes = Uint8Array.from(token.match(/../g)!,part=>Number.parseInt(part,16));
   try {need(await w.run(()=>nativeTokenSha256(tokenBytes))===original.native_token_sha256);}
   finally {tokenBytes.fill(0);}
   const encrypted = await w.run(()=>seal(token,encryptionKey(),activityTargetTokenAAD(credential.id,originalJSON)));
   need(live() && w.check()<challenge.deadline_ms);
   const claim = crypto.randomUUID();
   const persistentScope = immutableScope(original);
   const distributionDigest = release.signedEnvironmentReceiptSha256;
   const attemptGuard = [...attempt,originalJSON,pending.challenge_json];
   const roleAdmission = challenge.first_role ?
    `NOT EXISTS(SELECT 1 FROM ordinary_activity_roles WHERE ${roleScope})` :
    `EXISTS(SELECT 1 FROM ordinary_activity_roles WHERE ${roleScope} AND apple_counter=? AND apple_key_sha256=?
     AND role_core_public_key_spki_b64=? AND role_core_key_thumbprint=?)`;
   const roleArguments = challenge.first_role ? identity :
    [...identity,role!.apple_counter,pair.apple_key_sha256,role!.role_core_public_key_spki_b64,original.role_core_key_thumbprint];
   const [,write] = await w.run(()=>db.batch([
    db.prepare(`INSERT INTO ordinary_activity_roles(credential_id,transport_operation_id,role_core_public_key_spki_b64,
     role_core_key_thumbprint,apple_key_sha256,apple_counter,claim_id)
     SELECT ?,?,?,?,?,?,? WHERE ${samePair(true,authority)} AND ${openAttempt} AND ${eligibleDistribution(authority)} AND ${replaceableTarget} AND ${notClosed}
      AND ${roleAdmission}
     ON CONFLICT(credential_id,transport_operation_id) DO UPDATE SET apple_counter=excluded.apple_counter,claim_id=excluded.claim_id
     WHERE ?=0 AND apple_counter=? AND apple_counter<excluded.apple_counter AND apple_key_sha256=excluded.apple_key_sha256
      AND role_core_public_key_spki_b64=excluded.role_core_public_key_spki_b64 AND role_core_key_thumbprint=excluded.role_core_key_thumbprint`)
     .bind(...identity,input.role_core_public_key_spki_b64,original.role_core_key_thumbprint,pair.apple_key_sha256,counter,claim,
      ...pairGuard,...attemptGuard,distributionDigest,release.canonicalReceiptJSON,original.original_activity_expires_at_ms,...targetState,...closure,...roleArguments,challenge.first_role ? 1 : 0,role?.apple_counter??0),
    db.prepare(`INSERT INTO ordinary_activity_targets(credential_id,transport_operation_id,activity_id,registration_operation_id,
     consent_generation,session_binding_sha256,immutable_scope_json,original_json,attributes_utf8_b64u,distribution_receipt_sha256,
     expires_at_ms,token_ciphertext,token_nonce)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,?,? WHERE ${samePair(true,authority)} AND ${openAttempt} AND ${eligibleDistribution(authority)} AND ${replaceableTarget} AND ${notClosed}
     AND EXISTS(SELECT 1 FROM ordinary_activity_roles WHERE ${roleScope} AND claim_id=? AND apple_counter=?)
     ON CONFLICT(credential_id,transport_operation_id,activity_id) DO UPDATE SET registration_operation_id=excluded.registration_operation_id,
      original_json=excluded.original_json,distribution_receipt_sha256=excluded.distribution_receipt_sha256,
      token_ciphertext=excluded.token_ciphertext,token_nonce=excluded.token_nonce
     WHERE registration_operation_id=? AND immutable_scope_json=excluded.immutable_scope_json`)
     .bind(...target,original.operation_id,original.consent_generation,original.session_binding_sha256,persistentScope,originalJSON,
      input.attributes_utf8_b64u,distributionDigest,original.original_activity_expires_at_ms,encrypted.ciphertext,encrypted.nonce,
      ...pairGuard,...attemptGuard,distributionDigest,release.canonicalReceiptJSON,original.original_activity_expires_at_ms,...targetState,...closure,...identity,claim,counter,original.expected_registration_operation_id),
   ]));
   need(write.meta.changes===1 && live() && w.check()<challenge.deadline_ms);
   return Response.json({version:1,state:"registered",token_role:ACTIVITY_ROLE,activity_id:original.activity_id,
    presentation_id:original.presentation_id,presentation_generation:original.presentation_generation,
    registration_operation_id:original.operation_id,consent_generation:original.consent_generation,
    apns_environment:release.environment,expires_at_ms:original.original_activity_expires_at_ms,
    ...(original.update_scope===undefined ? {} : {update_scope:original.update_scope})},{headers});
  } catch {
   return Response.json({error:"live_activity_target_unavailable"},{status:503,headers});
  } finally {window?.close();}
 };
}

import {readProjectMobileActivityDistribution} from "../native-push/project-release-catalog";
import {projectMobileActivityRowsSQL} from "../native-push/project-release-runtime";
import { ACTIVITY_PLAYBACK_SCOPE, pairedMobileReleaseEligibilitySQL, selectOrdinarySignedDistribution } from "../host-wake-receiving/ordinary-distribution";
import { bytes } from "../surface-push/issuer-wire";
import type { ProviderConfiguration } from "../surface-push/provider";
import { need } from "../surface-push/wire";
import type { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";

export const origin = "https://api.djconnect.dev";
export const headers = {"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
export const sqlNow = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
export const scope = "credential_id=? AND transport_operation_id=?";
export const targetScope = scope+" AND activity_id=?";
export const attemptScope = scope+" AND activity_id=? AND operation_id=?";
const legacyDistribution = "SELECT signed_receipt_sha256,build,receipt_json,retired,NULL AS project_platform," +
 "NULL AS project_expires_at FROM ordinary_host_wake_distributions";

export function activityDistributions(authority?:string) {
 return authority ? `(${legacyDistribution} UNION ALL ${projectMobileActivityRowsSQL(authority)})`
  : `(${legacyDistribution})`;
}

export async function selectActivityDistribution(
 db:D1Database,original:{platform:"ios"|"ipados";apns_environment:Realm;update_scope?:string},build:string,
 deadline:number,signal:AbortSignal,now:()=>number,authority?:string,expectedDigest?:string,
) {
 if (authority&&original.apns_environment==="sandbox"&&original.update_scope===ACTIVITY_PLAYBACK_SCOPE) {
  const match=await db.prepare(`SELECT signed_receipt_sha256 FROM (${projectMobileActivityRowsSQL(authority)})
   WHERE build=? AND project_platform=? AND (? IS NULL OR signed_receipt_sha256=?) LIMIT 1`)
   .bind(build,original.platform,expectedDigest??null,expectedDigest??null).first<{signed_receipt_sha256:string}>();
  if (match) {
   const release=await readProjectMobileActivityDistribution(db,original.platform,build,authority,deadline,signal,now);
   need(release.signedEnvironmentReceiptSha256===match.signed_receipt_sha256);
   return release;
  }
 }
 const release=await selectOrdinarySignedDistribution(db,{original,assertedBundleVersion:build,expiresAt:deadline},now);
 need(expectedDigest===undefined||release.signedEnvironmentReceiptSha256===expectedDigest);
 return {...release,project:false as const};
}

export const retained = (authority?:string) => `FROM ordinary_activity_targets a
 JOIN ordinary_activity_roles r ON r.credential_id=a.credential_id AND r.transport_operation_id=a.transport_operation_id
 JOIN native_paired_transport_originals p ON p.credential_id=a.credential_id AND p.operation_id=a.transport_operation_id
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash
 JOIN ${activityDistributions(authority)} d ON d.signed_receipt_sha256=a.distribution_receipt_sha256
 WHERE a.credential_id=? AND a.transport_operation_id=? AND a.activity_id=? AND a.registration_operation_id=?
 AND a.consent_generation=? AND a.session_binding_sha256=? AND a.expires_at_ms>${sqlNow} AND p.credential_hash=? AND p.ha_install_id=?
 AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.distribution_receipt_sha256 IS NOT NULL AND p.evidence_expires_at_ms>${sqlNow} AND t.disabled=0
 AND length(a.token_ciphertext)>0 AND length(a.token_nonce)>0
 AND r.apple_key_sha256=p.apple_key_sha256 AND d.retired=0 AND ${pairedMobileReleaseEligibilitySQL(authority)}
 AND (d.project_platform IS NULL OR (d.project_platform=json_extract(a.original_json,'$.platform')
  AND json_extract(a.original_json,'$.update_scope')='${ACTIVITY_PLAYBACK_SCOPE}'
  AND json_extract(a.original_json,'$.apns_environment')='sandbox' AND d.project_expires_at>=a.expires_at_ms))
 AND NOT EXISTS(SELECT 1 FROM ordinary_activity_consent_withdrawals w WHERE w.credential_id=a.credential_id
  AND w.transport_operation_id=a.transport_operation_id AND w.consent_generation=a.consent_generation)`;
export const ACTIVITY_APNS_TOPIC = "dev.djconnect.ios.push-type.liveactivity";
export type Realm = "sandbox"|"production";
export interface ActivityProvider extends ProviderConfiguration {readonly environment:Realm;readonly topic:typeof ACTIVITY_APNS_TOPIC}
export interface Target {
 original_json:string; attributes_utf8_b64u:string; distribution_receipt_sha256:string; expires_at_ms:number;
 token_ciphertext:string; token_nonce:string; role_core_public_key_spki_b64:string; role_core_key_thumbprint:string;
 evidence_expires_at_ms:number; build:string;
}
export interface Attempt { request_json:string; challenge_json:string; deadline_ms:number }

export function uuid(value:unknown):asserts value is string {
 need(typeof value==="string" && /^[0-9a-f]{8}-[0-9a-f]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value));
}
export function clocks(value:Record<string,unknown>,now:number) {
 const issued=value.issued_at_ms, expires=value.expires_at_ms;
 need(typeof issued==="number" && Number.isSafeInteger(issued) && issued>=0 && issued<=now+1000 &&
  typeof expires==="number" && Number.isSafeInteger(expires) && now<expires && issued<expires && expires-issued<=15_000);
 return {issued,expires};
}
export async function prove(publicKey:string,signature:unknown,data:Uint8Array<ArrayBuffer>,window:RequestWindow) {
 need(typeof signature==="string");
 const raw=Uint8Array.from(atob(publicKey),char=>char.charCodeAt(0));
 need(raw.length===91);
 const key=await window.run(()=>crypto.subtle.importKey("spki",raw,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
 const proof=bytes(signature,64);
 need(await window.run(()=>crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,proof,data)));
}
export function parseActivityID(value:unknown):asserts value is string {
 need(typeof value==="string" && /^[^\u0000-\u0020\u007f]{1,200}$/u.test(value));
}

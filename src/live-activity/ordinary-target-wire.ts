import { canonical, need } from "../surface-push/wire";
import { closed, hex, id } from "../surface-push/issuer-wire";
import { ACTIVITY_PLAYBACK_SCOPE,isActivityUpdateScope,type ActivityUpdateScope } from "../host-wake-receiving/ordinary-distribution";

export const ACTIVITY_TARGET_PREFIX = "/v1/push/live-activity/ordinary/target/";
export const ACTIVITY_ROLE = "live_activity_update";
/** Private content is decoded against native Foundation UUIDs on Apple.
 * Keep neutral and terminal opaque-ID wire as-is. */
export const isPrivateActivityPresentationUUID=(value:unknown):value is string =>
 typeof value==="string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
const originalFields = ["version","token_role","transport_operation_id","operation_id","role_core_key_thumbprint",
 "platform","apns_environment","owner_binding_sha256","device_binding_sha256","source_binding_sha256","session_binding_sha256",
 "consent_generation","original_authorize_request_sha256","activity_id","presentation_id","presentation_generation",
 "attributes_utf8_sha256","native_token_sha256","expected_registration_operation_id","issued_at_ms","expires_at_ms","original_activity_expires_at_ms"] as const;

export interface ActivityTargetOriginal {
 readonly version:1;
 readonly token_role:typeof ACTIVITY_ROLE;
 readonly transport_operation_id:string;
 readonly operation_id:string;
 readonly role_core_key_thumbprint:string;
 readonly update_scope?:ActivityUpdateScope;
 readonly platform:"ios"|"ipados";
 readonly apns_environment:"sandbox"|"production";
 readonly owner_binding_sha256:string;
 readonly device_binding_sha256:string;
 readonly source_binding_sha256:string;
 readonly session_binding_sha256:string;
 readonly consent_generation:string;
 readonly original_authorize_request_sha256:string;
 readonly activity_id:string;
 readonly presentation_id:string;
 readonly presentation_generation:string;
 readonly attributes_utf8_sha256:string;
 readonly native_token_sha256:string;
 readonly expected_registration_operation_id:string|null;
 readonly issued_at_ms:number;
 readonly expires_at_ms:number;
 readonly original_activity_expires_at_ms:number;
}
export interface ActivityTargetChallenge {
 readonly version:1;
 readonly challenge_id:string;
 readonly nonce_b64url:string;
 readonly first_role:boolean;
 readonly original_sha256:string;
 readonly deadline_ms:number;
}

export function decodeActivityTargetOriginal(value:unknown,now:number):ActivityTargetOriginal {
 const hasUpdate=value!==null && typeof value==="object" && Object.hasOwn(value,"update_scope");
 closed(value,hasUpdate ? [...originalFields,"update_scope"] : originalFields);
 need(!hasUpdate || isActivityUpdateScope(value.update_scope));
 need(value.version===1 && value.token_role===ACTIVITY_ROLE &&
  (value.platform==="ios" || value.platform==="ipados") &&
  (value.apns_environment==="sandbox" || value.apns_environment==="production"));
 for (const field of ["transport_operation_id","presentation_id","presentation_generation"]) id(value[field]);
 need(value.update_scope!==ACTIVITY_PLAYBACK_SCOPE ||
  (isPrivateActivityPresentationUUID(value.presentation_id)&&isPrivateActivityPresentationUUID(value.presentation_generation)));
 need(typeof value.activity_id==="string" && /^[^\u0000-\u0020\u007f]{1,200}$/u.test(value.activity_id));
 for (const field of ["operation_id","consent_generation","expected_registration_operation_id"]) {
  if (field==="expected_registration_operation_id" && value[field]===null) continue;
  need(typeof value[field]==="string" && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value[field]));
 }
 for (const field of ["role_core_key_thumbprint","owner_binding_sha256","device_binding_sha256","source_binding_sha256",
  "session_binding_sha256","original_authorize_request_sha256","attributes_utf8_sha256","native_token_sha256"]) hex(value[field]);
 const issued = value.issued_at_ms, expires = value.expires_at_ms, activityEnd = value.original_activity_expires_at_ms;
 need(typeof issued==="number" && typeof expires==="number" && typeof activityEnd==="number" &&
  Number.isSafeInteger(issued) && Number.isSafeInteger(expires) && Number.isSafeInteger(activityEnd) &&
  issued>=0 && issued<=now+1000 && now<expires && issued<expires && expires-issued<=15_000 &&
  expires<=activityEnd && activityEnd-issued<=8*3600_000 && value.expected_registration_operation_id!==value.operation_id);
 return Object.freeze({...value}) as unknown as ActivityTargetOriginal;
}

const confirmPath = ACTIVITY_TARGET_PREFIX+"confirm";
/** SDK and role assertions share exact native fields. The already paired Core
 * transport key may prove possession for first role issuance only. */
export function activityTargetSigningBytes(challenge:ActivityTargetChallenge,original:ActivityTargetOriginal,
 purpose:"activity_role_and_device"|"first_role_transport_possession"):Uint8Array<ArrayBuffer> {
 need(purpose!=="first_role_transport_possession" || challenge.first_role);
 return Uint8Array.from(new TextEncoder().encode(canonical([
  purpose==="activity_role_and_device" ? "DJC-ORDINARY-ACTIVITY-TARGET-V1" : "DJC-ORDINARY-ACTIVITY-FIRST-ROLE-POSSESSION-V1",
  "POST",confirmPath,challenge,original,
 ])));
}

/** A negative-only assertion about exactly one already issued first challenge. */
export function activityTargetFirstWithdrawalSigningBytes(challenge:ActivityTargetChallenge,original:ActivityTargetOriginal,
 purpose:"candidate_role"|"paired_transport"):Uint8Array<ArrayBuffer> {
 need(challenge.first_role);
 return Uint8Array.from(new TextEncoder().encode(canonical([
  purpose==="candidate_role" ? "DJC-ORDINARY-ACTIVITY-FIRST-TARGET-WITHDRAW-ROLE-V1" :
   "DJC-ORDINARY-ACTIVITY-FIRST-TARGET-WITHDRAW-PAIR-V1",
  "POST",ACTIVITY_TARGET_PREFIX+"withdraw-first",challenge,original,
 ])));
}

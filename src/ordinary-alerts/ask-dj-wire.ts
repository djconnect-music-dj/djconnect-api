import {sha256Hex} from "../crypto";
import {bytes, closed, hex, id} from "../surface-push/issuer-wire";
import {canonical, need} from "../surface-push/wire";
import type {OrdinaryPairedAlertIdentity} from "./paired-authority";

export const outboundAskDJPath="/v1/push/ask-dj/outbound/ios";
export const outboundMacAskDJPath="/v1/push/ask-dj/outbound/macos";
export const outboundAskDJAudience="djconnect-ordinary-ask-dj-outbound";
export const outboundAskDJUnavailable="ordinary_ask_dj_unavailable";
export const outboundAskDJChallengeMs=5_000;
export const outboundAskDJExpiryMs=300_000;
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const domain="DJC-ORDINARY-ASK-DJ-OUTBOUND-V1";
const fields=["version","ha_install_id","install_credential_id","transport_operation_id","pairing_generation",
 "profile_binding","device_id","client_type","apns_environment","created_at_ms","expires_at_ms","notification"] as const;
const challengeFields=["version","audience","original_sha256","nonce","deadline_ms"] as const;

export type AskDJNotification = Readonly<
 {kind:"history";history_revision:number;needs_confirmation:boolean;client_message_id:string|null}
 | {kind:"private_reply";client_message_id:string}
>;
export interface AskDJOriginal extends OrdinaryPairedAlertIdentity {
 readonly version: 1;
 readonly created_at_ms: number;
 readonly expires_at_ms: number;
 readonly notification: AskDJNotification;
}
export interface AskDJChallenge {
 readonly version: 1;
 readonly audience: typeof outboundAskDJAudience;
 readonly original_sha256: string;
 readonly nonce: string;
 readonly deadline_ms: number;
}

function decodeNotification(value:unknown):AskDJNotification {
 const privateReply=value!==null && typeof value==="object" && Object.getOwnPropertyDescriptor(value,"kind")?.value==="private_reply";
 closed(value,privateReply ? ["kind","client_message_id"] : ["kind","history_revision","needs_confirmation","client_message_id"]);
 if (privateReply) need(typeof value.client_message_id==="string" && uuid.test(value.client_message_id));
 else need(value.kind==="history" && Number.isSafeInteger(value.history_revision) && Number(value.history_revision)>0
  && typeof value.needs_confirmation==="boolean"
  && (value.client_message_id===null || typeof value.client_message_id==="string" && uuid.test(value.client_message_id)));
 return Object.freeze({...value}) as unknown as AskDJNotification;
}

export function decodeAskDJOriginal(value:unknown,platform:OrdinaryPairedAlertIdentity["client_type"]="ios"):AskDJOriginal {
 closed(value,fields);
 const notification=decodeNotification(value.notification);
 for (const field of ["ha_install_id","install_credential_id","transport_operation_id","pairing_generation"] as const) id(value[field]);
 hex(value.profile_binding);
 const created=value.created_at_ms, expires=value.expires_at_ms;
 need(value.version===1 && value.client_type===platform && typeof value.device_id==="string"
  && (platform==="macos" ? /^djconnect-macos-[A-Za-z0-9]{12}$/ : /^djconnect-ios-[A-Za-z0-9]{12}$/).test(value.device_id)
  && (value.apns_environment==="sandbox" || platform==="ios" && value.apns_environment==="production")
  && typeof created==="number" && Number.isSafeInteger(created) && created>0
  && typeof expires==="number" && Number.isSafeInteger(expires) && expires>created && expires-created<=outboundAskDJExpiryMs
  && (notification.kind!=="private_reply" || expires%1000===0));
 return Object.freeze({...value,notification}) as unknown as AskDJOriginal;
}

export async function decodeAskDJProof(value:unknown,platform:OrdinaryPairedAlertIdentity["client_type"]="ios") {
 closed(value,["version","original","challenge","core_signature_b64url"]);
 need(value.version===1 && typeof value.core_signature_b64url==="string",outboundAskDJUnavailable,403);
 const signature=bytes(value.core_signature_b64url,64) as Uint8Array<ArrayBuffer>;
 const original=decodeAskDJOriginal(value.original,platform);
 closed(value.challenge,challengeFields);
 const challenge=Object.freeze({...value.challenge}) as unknown as AskDJChallenge;
 const originalSha256=await sha256Hex(canonical(original));
 need(challenge.version===1 && challenge.audience===outboundAskDJAudience && challenge.original_sha256===originalSha256
  && Number.isSafeInteger(challenge.deadline_ms) && challenge.deadline_ms>0
  && typeof challenge.nonce==="string",outboundAskDJUnavailable,403);
 bytes(challenge.nonce,32);
 return {original,challenge,signature,originalSha256};
}

export function ordinaryAskDJSigningBytes(challenge:AskDJChallenge,original:AskDJOriginal) {
 return Uint8Array.from(new TextEncoder().encode(canonical([domain,"POST",(original.client_type==="macos" ? outboundMacAskDJPath : outboundAskDJPath)+"/dispatch",challenge,original])));
}

export function askDJPublicationKey(original:AskDJOriginal) {
 const notification=original.notification;
 return sha256Hex(canonical([domain,original.ha_install_id,original.profile_binding,original.device_id,
  notification.kind,notification.kind==="history" ? notification.history_revision : notification.client_message_id]));
}

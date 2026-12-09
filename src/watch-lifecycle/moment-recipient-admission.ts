// Protected Watch alert admission candidate. Not a WidgetKit or ordinary registration receipt.
import {base64Url,sha256Hex} from "../crypto";
import {bytes,closed,hex,id} from "../surface-push/issuer-wire";
import {canonical,need,parseStrictJson} from "../surface-push/wire";
import {consumeFirstKeyApple,createWidgetFirstKeyAppleVerifier} from "../native-push/first-key-apple";
import {watchDispatchScopeBinding,type WatchDispatchScope} from "./dispatch-identity";
import {boundedWork,momentAlertTopics} from "../watch-moment/service";

export const watchMomentFirstKeyAudience="djconnect-watch-moment-alert-first-key";
export const watchMomentFirstKeyPath="/internal/push/watch/moments/first-key";
export const watchMomentRole="watch_moment_alert";
const topic=momentAlertTopics.watchos;
const team="ZEML4LPXH4";
const short=(v:unknown):v is number=>typeof v==="number"&&Number.isSafeInteger(v)&&v>0;
const fields=["version","audience","operation_id","installation","receiver","incarnation","epoch","key_fingerprint",
 "ha_user_hash","device_id","registration_id","apns_token_sha256","apns_environment","protected_release_receipt_sha256",
 "challenge_nonce","expires_at_ms","consent_generation","watch_build","app_attest_environment"] as const;
export interface WatchMomentNativeChallenge extends WatchDispatchScope {
 version:1;
 audience:typeof watchMomentFirstKeyAudience;
 operation_id:string;
 ha_user_hash:string;
 device_id:string;
 registration_id:string;
 apns_token_sha256:string;
 apns_environment:"sandbox"|"production";
 protected_release_receipt_sha256:string;
 challenge_nonce:string;
 expires_at_ms:number;
 consent_generation:string;
 watch_build:string;
 app_attest_environment:"development"|"production";
}
export interface ProtectedWatchMomentRelease {
 platform:"watchos";
 bundle_id:string;
 team_id:string;
 signed_build:string;
 distribution:"development"|"testflight";
 apns_environment:"sandbox"|"production";
 protected_release_receipt_sha256:string;
}
interface WatchMomentGrant {
 version:1;
 scope:typeof watchMomentRole;
 first_key_transcript_sha256:string;
 apple_key_sha256:string;
 consent_revision:number;
 consent_operation:string;
 consent_body_sha256:string;
 consent_committed_at_ms:number;
 expires_at_ms:number;
}
interface Admission {
 original:Readonly<WatchMomentNativeChallenge>;
 grant:Readonly<WatchMomentGrant>;
 expires_at_ms:number;
}
export interface VerifiedWatchMomentRecipient {readonly kind:"verified_watch_moment_recipient"}
const recipients=new WeakMap<VerifiedWatchMomentRecipient,Readonly<Admission>>();
const utf8=new TextEncoder();
export const watchMomentFirstKeySigningBytes=(original:unknown)=>Uint8Array.from(utf8.encode(canonical([
 "DJC-WATCH-MOMENTS-FIRST-KEY-V1","POST",watchMomentFirstKeyPath,original,
])));
export const watchMomentRecipientGrantSigningBytes=(grant:unknown)=>Uint8Array.from(utf8.encode(canonical([
 "DJC-WATCH-MOMENTS-RECIPIENT-GRANT-V1",grant,
])));

function base64(value:unknown,length:number,maximum=length):Uint8Array<ArrayBuffer> {
 need(typeof value==="string"&&value.length<=Math.ceil(maximum/3)*4);
 const decoded=atob(value);
 need(decoded.length>=length&&decoded.length<=maximum&&btoa(decoded)===value);
 return Uint8Array.from(decoded,c=>c.charCodeAt(0));
}

/** Policy supplied by a protected release reader on the private owner. The
 * claimed device/app identity never selects a policy. Development and
 * TestFlight use different AAGUIDs, receipts and Apple validation categories. */
export function watchMomentProtectedApplePolicy(release:Readonly<ProtectedWatchMomentRelease>) {
 closed(release,["platform","bundle_id","team_id","signed_build","distribution","apns_environment","protected_release_receipt_sha256"]);
 hex(release.protected_release_receipt_sha256);
 need(release.platform==="watchos"&&release.bundle_id===topic&&release.team_id===team&&
  typeof release.signed_build==="string"&&/^[1-9][0-9]{0,19}$/.test(release.signed_build)&&
  (release.apns_environment==="sandbox"&&release.distribution==="development"||
   release.apns_environment==="production"&&release.distribution==="testflight"));
 return Object.freeze({profile:"host_wake_apple_properties_attestation_v2",app_identifier:`${team}.${topic}`,
  app_attest_environment:release.apns_environment==="sandbox"?"development":"production",bundle_version:release.signed_build,
  launch_validation_category_b64:release.apns_environment==="sandbox"?"AwAAAA==":"AgAAAA=="});
}

export interface WatchMomentNativeTrust {
 /** Set only by private operator/release owner, not a public request. */
 release:Readonly<ProtectedWatchMomentRelease>;
 grantIssuer:CryptoKey;
 assertCurrent():void;
}

function prepareWatchMomentProof(original:WatchMomentNativeChallenge,proof:unknown,trust:WatchMomentNativeTrust,signal:AbortSignal) {
 const challenge=Object.freeze({...original});
 closed(challenge,fields);
 need(challenge.version===1&&challenge.audience===watchMomentFirstKeyAudience&&watchDispatchScopeBinding(challenge));
 id(challenge.operation_id);id(challenge.registration_id);
 hex(challenge.ha_user_hash);hex(challenge.apns_token_sha256);hex(challenge.protected_release_receipt_sha256);hex(challenge.consent_generation);
 need(/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(challenge.device_id));
 bytes(challenge.challenge_nonce,32);
 const now=Date.now();
 need(short(challenge.expires_at_ms)&&challenge.expires_at_ms>now&&challenge.expires_at_ms-now<=120_000);
 const policy=watchMomentProtectedApplePolicy(trust.release);
 need(challenge.apns_environment===trust.release.apns_environment&&
  challenge.protected_release_receipt_sha256===trust.release.protected_release_receipt_sha256&&
  challenge.watch_build===policy.bundle_version&&challenge.app_attest_environment===policy.app_attest_environment);
 const current=()=>{
  const live:unknown=trust.assertCurrent(),at=Date.now();
  if(live instanceof Promise)void live.catch(()=>{});
  need(!signal.aborted&&live===undefined&&at>=now&&at<challenge.expires_at_ms);
  return at;
 };
 current();
 closed(proof,["version","operation_id","key_id_b64","attestation_b64"]);
 need(proof.version===1&&proof.operation_id===challenge.operation_id&&typeof proof.key_id_b64==="string");
 const keyId=proof.key_id_b64;
 base64(keyId,32);
 const attestation=base64(proof.attestation_b64,1,9216),transcript=watchMomentFirstKeySigningBytes(challenge);
 return {challenge,policy,current,keyId,attestation,transcript,trust,signal};
}
type WatchMomentProof = ReturnType<typeof prepareWatchMomentProof>;

async function retainedGrant(context:WatchMomentProof,signedGrant:unknown):Promise<Readonly<WatchMomentGrant>> {
 const {challenge,transcript,keyId,trust,current}=context,now=current();
 closed(signedGrant,["payload","signature_b64url"]);
 const grant=signedGrant.payload;
 closed(grant,["version","scope","first_key_transcript_sha256","apple_key_sha256","consent_revision","consent_operation",
  "consent_body_sha256","consent_committed_at_ms","expires_at_ms"]);
 const snapshot=Object.freeze({...grant});
 id(snapshot.consent_operation);hex(snapshot.consent_body_sha256);
 need(snapshot.version===1&&snapshot.scope===watchMomentRole&&short(snapshot.consent_revision)&&short(snapshot.consent_committed_at_ms)&&
  snapshot.consent_committed_at_ms<=now&&short(snapshot.expires_at_ms)&&snapshot.expires_at_ms>now&&snapshot.expires_at_ms-now<=86400000&&
  snapshot.first_key_transcript_sha256===await sha256Hex(new TextDecoder().decode(transcript))&&
  snapshot.apple_key_sha256===await sha256Hex(keyId)&&
  challenge.consent_generation===await sha256Hex(canonical([snapshot.consent_revision,snapshot.consent_operation,snapshot.consent_body_sha256])));
 need(typeof signedGrant.signature_b64url==="string"&&trust.grantIssuer.type==="public"&&trust.grantIssuer.algorithm.name==="ECDSA"&&
  (trust.grantIssuer.algorithm as {namedCurve?:string}).namedCurve==="P-256"&&await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},
   trust.grantIssuer,Uint8Array.from(bytes(signedGrant.signature_b64url,64)),watchMomentRecipientGrantSigningBytes(snapshot)));
 current();
 return snapshot as unknown as Readonly<WatchMomentGrant>;
}

/** This continuation is private: no caller-supplied result can stand in for the
 * one-use Apple verifier handle, and no evidence is serialized to a signer. */
async function verifyWatchApple(context:WatchMomentProof) {
 const {challenge,policy,attestation,keyId,transcript,signal,current}=context;
 current();
 const verify=createWidgetFirstKeyAppleVerifier(policy); // Shared Apple crypto only, not a Widget receipt or authority.
 const decision=await verify(attestation,keyId,transcript,challenge.expires_at_ms,signal);
 const evidence=consumeFirstKeyApple(decision,transcript,keyId);
 current();
 need(evidence);
 const verified=parseStrictJson(evidence.policy_json) as {app_identifier?:string;bundle_version?:string;launch_validation_category_b64?:string};
 need(verified.app_identifier===policy.app_identifier&&verified.bundle_version===policy.bundle_version&&
  verified.launch_validation_category_b64===policy.launch_validation_category_b64);
 return {keySha256:await sha256Hex(evidence.key_id_b64),expiresAtMs:Math.min(evidence.evidence_expires_at_ms,evidence.status_expires_at_ms)};
}
function recipient(context:WatchMomentProof,grant:Readonly<WatchMomentGrant>,appleExpiry:number) {
 const expires=Math.min(grant.expires_at_ms,appleExpiry);
 need(expires>context.current());
 const result=Object.freeze({kind:"verified_watch_moment_recipient"} as const);
 recipients.set(result,Object.freeze({original:context.challenge,grant,expires_at_ms:expires}));
 return result;
}

/** Compatibility for already-signed detached grants in offline qualification.
 * It verifies both independent proofs but is NOT a post-verified grant issuer. */
export async function verifyWatchMomentRecipient(original:WatchMomentNativeChallenge,proof:unknown,signedGrant:unknown,
 trust:WatchMomentNativeTrust|undefined,signal:AbortSignal):Promise<VerifiedWatchMomentRecipient|null> {
 if(!trust)return null;
 try {
  const context=prepareWatchMomentProof(original,proof,trust,signal);
  const grant=await retainedGrant(context,signedGrant);
  const apple=await verifyWatchApple(context);
  return recipient(context,grant,apple.expiresAtMs);
 }catch{return null;}
}

export interface WatchMomentAcceptedConsent {
 revision:number;
 operation:string;
 bodySha256:string;
 acceptedAtMs:number;
}
export interface WatchMomentPostKeySigningPort {
 expiresAtMs:number;
 sign(transcript:Uint8Array<ArrayBuffer>,signal:AbortSignal):Promise<Uint8Array>;
}

/** The actor injects its exact signed and independently confirmed consent
 * reader. Only after the genuine verifier continuation can the signer see
 * canonical grant bytes; even successful signing confers no receipt until
 * the owning actor confirms the original again and durably consumes it. */
export async function issueWatchMomentRecipientAfterApple(original:WatchMomentNativeChallenge,proof:unknown,
 trust:WatchMomentNativeTrust,readConsent:(signal:AbortSignal)=>Promise<Readonly<WatchMomentAcceptedConsent>|null>,
 signer:WatchMomentPostKeySigningPort,signal:AbortSignal):Promise<VerifiedWatchMomentRecipient|null> {
 try {
  const context=prepareWatchMomentProof(original,proof,trust,signal);
  const read=async()=>{
   const observed=await boundedWork(readConsent(signal),signal),at=context.current();
   need(observed&&short(observed.revision)&&short(observed.acceptedAtMs)&&observed.acceptedAtMs<=at);
   const result=Object.freeze({...observed});
   id(result.operation);hex(result.bodySha256);
   need(context.challenge.consent_generation===await sha256Hex(canonical([result.revision,result.operation,result.bodySha256])));
   return result;
  };
  need(short(signer.expiresAtMs)&&signer.expiresAtMs>context.current());
  const before=await read();
  const apple=await verifyWatchApple(context);
  const afterApple=await read(),now=context.current();
  need(canonical(before)===canonical(afterApple));
  const expires=Math.min(apple.expiresAtMs,signer.expiresAtMs,now+86_400_000);
  need(short(expires)&&now<expires);
  const payload:WatchMomentGrant=Object.freeze({version:1,scope:watchMomentRole,
   first_key_transcript_sha256:await sha256Hex(new TextDecoder().decode(context.transcript)),apple_key_sha256:apple.keySha256,
   consent_revision:afterApple.revision,consent_operation:afterApple.operation,consent_body_sha256:afterApple.bodySha256,
   consent_committed_at_ms:afterApple.acceptedAtMs,expires_at_ms:expires});
  need(context.current()<expires);
  const signature=Uint8Array.from(await boundedWork(signer.sign(watchMomentRecipientGrantSigningBytes(payload),signal),signal));
  need(signature.length===64);
  const grant=await retainedGrant(context,{payload,signature_b64url:base64Url(signature.buffer)});
  need(canonical(await read())===canonical(afterApple));
  return recipient(context,grant,apple.expiresAtMs);
 }catch{return null;}
}

export function readVerifiedWatchMomentRecipient(value:VerifiedWatchMomentRecipient,now:number) {
 const retained=recipients.get(value);
 return retained&&short(now)&&now<retained.expires_at_ms?retained:null;
}

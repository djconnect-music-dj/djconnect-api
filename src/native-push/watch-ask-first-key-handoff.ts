/** Unmounted first-key handoff, intentionally separate from status and Moments. */
import {base64Encode} from "../crypto";
import {bytes,closed} from "../surface-push/issuer-wire";
import {canonical} from "../surface-push/wire";
import type {WatchAskStatusScope} from "./watch-ask-owner-proof";

export const WATCH_ASK_FIRST_KEY="watch_ask_dj_first_key";
export const WATCH_ASK_RELEASE_ROLE="watch_ask_dj_alert";
const app="ZEML4LPXH4.dev.djconnect.ios.watch";
const appleCryptoScope="APPLE_ATTESTATION_AND_RECEIPT_CRYPTO_STATUS_ONLY_NO_ENROLLMENT";
const hex=/^[a-f0-9]{64}$/, id=/^[A-Za-z0-9_-]{1,160}$/;
const sha=async(raw:Uint8Array<ArrayBuffer>)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",raw)),
 b=>b.toString(16).padStart(2,"0")).join("");
const b64=(s:string)=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
const finite=(x:unknown):x is number=>typeof x==="number"&&Number.isSafeInteger(x)&&x>0;
const match=(x:unknown,p:RegExp)=>typeof x==="string"&&p.test(x)&&!/^0+$/.test(x);
export interface AskFirstKeyAppScope {
 readonly purpose:typeof WATCH_ASK_FIRST_KEY;
 readonly pairingEpoch:string;
 readonly ownerReceiptDigest:string;
 readonly askConsentRevision:number;
 readonly nativeRegistrationDigest:string;
 readonly protectedReleaseDigest:string;
}

export interface AskFirstKeyAuthority {
 readonly scope:AskFirstKeyAppScope;
 /** Independently selected exact Watch owner/credential/pair and recipient. */
 readonly owner:WatchAskStatusScope;
 readonly releaseRole:typeof WATCH_ASK_RELEASE_ROLE;
 readonly appIdentifier:typeof app;
 readonly signedBuild:string;
 readonly apsRealm:"sandbox"|"production";
 readonly appAttestRealm:"development"|"production";
 readonly launchCategory:string;
 readonly operation:string;
 /** Standard canonical base64 for the original 32-byte issuer nonce. */
 readonly challengeNonce:string;
 readonly issuedAt:number;
 readonly expiresAt:number;
 /** Independently bounded lifetime of this exact release/owner/consent. */
 readonly authorityExpiresAt:number;
 /** Status/Core/Moments and otherwise previously assigned role keys. */
 readonly reservedOtherRoleSPKIs:readonly string[];
 assertCurrent():void;
}

type CryptoEvidence = {
 readonly scope:typeof appleCryptoScope;
 readonly bundle_version:string;
 readonly launch_validation_category_b64:string;
 readonly public_key_spki_b64:string;
 readonly expires:number;
 readonly statusExpiresAt:number;
};

export interface AskFirstKeyReceipt {
 readonly kind:"watch_ask_dj_protected_first_key_receipt_v1";
 readonly purpose:typeof WATCH_ASK_FIRST_KEY;
 readonly operation:string;
 readonly owner:WatchAskStatusScope;
 readonly application_scope:AskFirstKeyAppScope;
 readonly signed_build:string;
 readonly aps_realm:AskFirstKeyAuthority["apsRealm"];
 readonly app_attest_realm:AskFirstKeyAuthority["appAttestRealm"];
 readonly challenge_sha256:string;
 readonly apple_key_id_sha256:string;
 readonly apple_key_spki_sha256:string;
 readonly expires_at_ms:number;
}

export interface AskFirstKeyPorts {
 /** Resolve original challenge from a protected role-specific authority. */
 capture(operation:string,signal:AbortSignal):Promise<AskFirstKeyAuthority|null>;
 /** Trusted dedicated verifier computes Apple chain, nonce, app/RP/AAGUID and
  * receipt/expiry/status checks. Caller flags cannot implement this callback.
  * `clientData` is preimage; real Apple verifier itself SHA256s this. */
 verifyApple(raw:Uint8Array<ArrayBuffer>,clientData:Uint8Array<ArrayBuffer>,keyId:string,
  policy:Readonly<{profile:"host_wake_apple_properties_attestation_v2"; app_identifier:string;
   bundle_version:string; app_attest_environment:"development"|"production";launch_validation_category_b64:string}>,
  expiresAt:number,signal:AbortSignal):Promise<CryptoEvidence|null>;
 /** Commit an attempt exactly once before external Apple verification.
  * Never delete/reset on uncertain result; separately fence overall operation. */
 reserveOnce(operation:string,challengeSha:string,assertCurrent:()=>void):Promise<boolean>;
 /** Atomic compare-and-retain on the same spent attempt, active owner/grant
  * and unique Apple key across protected roles; false on replay/drift. */
 retainOnce(receipt:AskFirstKeyReceipt,assertCurrent:()=>void):Promise<boolean>;
}

function bytesCanonical(s:string,size:number) {
 const raw=b64(s);
 if(raw.length!==size||base64Encode(raw)!==s)throw Error("watch_ask_first_key_unavailable");
 return raw;
}
function checked(x:unknown):asserts x {if(!x)throw Error("watch_ask_first_key_unavailable");}
const record=<T extends object>(o:T):Readonly<T>=>Object.freeze({...o});
export function watchAskFirstKeyClientData(g:AskFirstKeyAuthority) {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-WATCH-ASK-DJ-FIRST-KEY-ATTESTATION-V1",WATCH_ASK_FIRST_KEY,g.operation,g.challengeNonce,
  g.issuedAt,g.expiresAt,g.authorityExpiresAt,g.scope,g.owner,g.releaseRole,g.appIdentifier,g.signedBuild,
  g.apsRealm,g.appAttestRealm,g.launchCategory,
 ])));
}
/** Issuer delivers exactly this digest as Swift protectedClientDataHash. */
export async function watchAskFirstKeyClientDataHash(g:AskFirstKeyAuthority) {
 return new Uint8Array(await crypto.subtle.digest("SHA-256",watchAskFirstKeyClientData(g)));
}

export async function retainWatchAskFirstKey(input:unknown,signal:AbortSignal,ports?:AskFirstKeyPorts,now:()=>number=Date.now)
 :Promise<AskFirstKeyReceipt|null> {
 try{
  if(!ports||signal.aborted)return null;
  closed(input,["scope","operation","keyID","attestation_b64"]);
  checked(typeof input.operation==="string"&&id.test(input.operation)&&typeof input.keyID==="string"&&
          typeof input.attestation_b64==="string"&&input.attestation_b64.length>0&&input.attestation_b64.length<=21848);
  const scope=input.scope;
  closed(scope,["purpose","pairingEpoch","ownerReceiptDigest","askConsentRevision","nativeRegistrationDigest","protectedReleaseDigest"]);
  checked(scope.purpose===WATCH_ASK_FIRST_KEY&&match(scope.pairingEpoch,id)&&finite(scope.askConsentRevision)&&
   [scope.ownerReceiptDigest,scope.nativeRegistrationDigest,scope.protectedReleaseDigest].every(value=>match(value,hex)));
  const start=now(), assertInput=canonical(scope);
  const keyID=input.keyID, key=bytesCanonical(keyID,32), raw=b64(input.attestation_b64);
  checked(raw.length>=1&&raw.length<=9216&&base64Encode(raw)===input.attestation_b64);
  const grant=await ports.capture(input.operation,signal);
  checked(grant&&grant.operation===input.operation&&canonical(grant.scope)===assertInput&&
   grant.releaseRole===WATCH_ASK_RELEASE_ROLE&&grant.appIdentifier===app&&match(grant.signedBuild,/^[1-9][0-9]{0,19}$/)&&
   (grant.apsRealm==="sandbox"||grant.apsRealm==="production")&&
   (grant.appAttestRealm==="development"||grant.appAttestRealm==="production")&&
   grant.owner.realm===grant.apsRealm&&grant.owner.pair_generation===scope.pairingEpoch&&
   grant.owner.native_recipient_sha256===scope.nativeRegistrationDigest&&grant.owner.consent_revision===scope.askConsentRevision);
  const nonce=bytesCanonical(grant.challengeNonce,32);
  checked(nonce.some(x=>x!==0));
  const category=bytesCanonical(grant.launchCategory,4);
  checked([2,3,4,5].includes(new DataView(category.buffer).getUint32(0,true)));
  const owner=record(grant.owner), appScope=record(grant.scope);
  const exact=record({...grant,owner,scope:appScope});
  const original=canonical([grant.operation,grant.challengeNonce,grant.issuedAt,grant.expiresAt,grant.authorityExpiresAt,grant.owner,
   grant.scope,grant.appIdentifier,grant.releaseRole,grant.signedBuild,grant.apsRealm,grant.appAttestRealm,grant.launchCategory,
   grant.reservedOtherRoleSPKIs]);
  let last=start;
  const assertCurrent=()=>{
   const at=now();
   checked(!signal.aborted&&finite(at)&&at>=last&&at<start+5_000&&finite(grant.issuedAt)&&finite(grant.expiresAt)&&
    grant.issuedAt<=start&&at<grant.expiresAt&&grant.expiresAt<=grant.issuedAt+5000&&
    finite(grant.authorityExpiresAt)&&grant.expiresAt<=grant.authorityExpiresAt&&
    canonical([grant.operation,grant.challengeNonce,grant.issuedAt,grant.expiresAt,grant.authorityExpiresAt,grant.owner,grant.scope,
     grant.appIdentifier,grant.releaseRole,grant.signedBuild,grant.apsRealm,grant.appAttestRealm,grant.launchCategory,
     grant.reservedOtherRoleSPKIs])===original);
   grant.assertCurrent();last=at;
  };
  const clientData=watchAskFirstKeyClientData(exact);
  const challenge_sha256=await sha(clientData);
  assertCurrent();
  checked(await ports.reserveOnce(exact.operation,challenge_sha256,assertCurrent));
  assertCurrent();
  const evidence=await ports.verifyApple(raw,clientData,keyID,{
   profile:"host_wake_apple_properties_attestation_v2",app_identifier:app,bundle_version:exact.signedBuild,
   app_attest_environment:exact.appAttestRealm,launch_validation_category_b64:exact.launchCategory,
  },exact.expiresAt,signal);
  assertCurrent();
  checked(evidence&&evidence.scope===appleCryptoScope&&evidence.bundle_version===exact.signedBuild&&
   evidence.launch_validation_category_b64===exact.launchCategory&&finite(evidence.expires)&&finite(evidence.statusExpiresAt));
  const spki=bytesCanonical(evidence.public_key_spki_b64,91);
  const verified=await crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},true,["verify"]);
  const publicPoint=new Uint8Array(await crypto.subtle.exportKey("raw",verified) as ArrayBuffer);
  const apple_key_id_sha256=await sha(publicPoint);
  checked(apple_key_id_sha256===Array.from(key,x=>x.toString(16).padStart(2,"0")).join(""));
  const apple_key_spki_sha256=await sha(spki);
  checked(Array.isArray(grant.reservedOtherRoleSPKIs)&&grant.reservedOtherRoleSPKIs.every(value=>match(value,hex))&&
   !grant.reservedOtherRoleSPKIs.includes(apple_key_spki_sha256));
  const expires_at_ms=Math.min(evidence.expires,evidence.statusExpiresAt,exact.authorityExpiresAt);
  assertCurrent();
  checked(expires_at_ms>last);
  const receipt:AskFirstKeyReceipt=record({kind:"watch_ask_dj_protected_first_key_receipt_v1",purpose:WATCH_ASK_FIRST_KEY,
   operation:exact.operation,owner,application_scope:appScope,signed_build:exact.signedBuild,aps_realm:exact.apsRealm,
   app_attest_realm:exact.appAttestRealm,challenge_sha256,apple_key_id_sha256,apple_key_spki_sha256,expires_at_ms});
  checked(await ports.retainOnce(receipt,assertCurrent));
  assertCurrent();
  return receipt;
 }catch{return null;}
}

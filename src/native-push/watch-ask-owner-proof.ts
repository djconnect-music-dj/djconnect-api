/** Unmounted Watch Ask DJ owner-proof primitive. No issuer, routes or defaults.
 * A project trust authority must select an independently verified, current,
 * Ask-DJ-specific Watch/pair owner snapshot. The request never selects a key. */
import {base64Encode} from "../crypto";
import {bytes,closed} from "../surface-push/issuer-wire";
import {canonical} from "../surface-push/wire";

const domain="DJC-WATCH-ASK-DJ-OWNER-STATUS-V1";
export const WATCH_ASK_OWNER_AUDIENCE="relay-watch-ask-dj-owner-status-v1";
export const WATCH_ASK_OWNER_ROLE="watch_ask_dj_owner_status";
const route="/v1/push/registration/status";
const maxProofMs=5_000;
const digest=/^[a-f0-9]{64}$/;
const ident=/^[A-Za-z0-9_-]{1,160}$/;
const watch=/^djconnect-watchos-[A-Za-z0-9]{12}$/;
const fingerprint=(view:ArrayBuffer)=>Array.from(new Uint8Array(view),b=>b.toString(16).padStart(2,"0")).join("");

export interface WatchAskStatusScope {
 readonly installation:string;
 readonly credential_id:string;
 readonly credential_hash:string;
 readonly watch_device_id:string;
 readonly registration_id:string;
 readonly realm:"sandbox"|"production";
 readonly native_recipient_sha256:string;
 readonly ha_user_hash:string;
 readonly pair_binding:string;
 readonly pair_generation:string;
 readonly profile_binding:string;
 readonly consent_revision:number;
}

export interface WatchAskStatusEnvelope {
 readonly contract_version:1;
 readonly role:typeof WATCH_ASK_OWNER_ROLE;
 readonly audience:typeof WATCH_ASK_OWNER_AUDIENCE;
 readonly scope:WatchAskStatusScope;
 readonly issuer_generation:number;
 readonly nonce:string;
 readonly issued_at_ms:number;
 readonly expires_at_ms:number;
 readonly signature:string;
}

export interface CurrentWatchAskOwner {
 readonly role:typeof WATCH_ASK_OWNER_ROLE;
 readonly scope:WatchAskStatusScope;
 readonly issuer_generation:number;
 readonly public_spki_b64:string;
 readonly public_spki_sha256:string;
 readonly expires_at_ms:number;
 /** Synchronous lease/causal guard, not a stale Boolean or database row. */
 assertCurrent():void;
}

export interface WatchAskOwnerAuthority {
 /** No scope fields or keys are accepted from the envelope for this lookup.
  * The argument is the already selected authorized HA/device/registration
  * route coordinates, including its validated live installation credential. */
 capture(routeScope:WatchAskStatusScope, signal:AbortSignal):Promise<CurrentWatchAskOwner|null>;
}

const rules={
 installation:ident,credential_id:ident,credential_hash:digest,watch_device_id:watch,registration_id:ident,realm:/^(sandbox|production)$/,native_recipient_sha256:digest,
 ha_user_hash:digest,pair_binding:digest,pair_generation:ident,profile_binding:/^[a-f0-9]{32}$/,
};
function generation(value:unknown):value is number {
 return typeof value==="number"&&Number.isSafeInteger(value)&&value>0;
}
function scopeShape(value:unknown):value is WatchAskStatusScope {
 try{
  closed(value,[...Object.keys(rules),"consent_revision"]);
  for(const [name,pattern] of Object.entries(rules)){
   const v=(value as Record<string,unknown>)[name];
   if(typeof v!=="string"||!pattern.test(v)||/^0+$/.test(v))return false;
  }
  return generation(value.consent_revision);
 }catch{return false;}
}
function envelopeShape(value:unknown):value is WatchAskStatusEnvelope {
 try{
  closed(value,["contract_version","role","audience","scope","issuer_generation","nonce",
   "issued_at_ms","expires_at_ms","signature"]);
  const v=value;
  return v.contract_version===1&&v.role===WATCH_ASK_OWNER_ROLE&&v.audience===WATCH_ASK_OWNER_AUDIENCE
   &&scopeShape(v.scope)&&generation(v.issuer_generation)&&typeof v.nonce==="string"&&typeof v.signature==="string"
   &&generation(v.issued_at_ms)&&generation(v.expires_at_ms);
 }catch{return false;}
}

export function watchAskOwnerStatusSigningBytes(v:Omit<WatchAskStatusEnvelope,"signature">) {
 return Uint8Array.from(new TextEncoder().encode(canonical([domain,"POST",route,v.contract_version,v.role,v.audience,
  v.scope,v.issuer_generation,v.nonce,v.issued_at_ms,v.expires_at_ms])));
}

/** The returned guard keeps readback within the same validated proof window.
 * Caller must recheck it after atomic current registration+consent D1 read;
 * no proof result can grant fanout, create registrations, or authorize APNs. */
export async function verifyWatchAskOwnerProof(input:{
 readonly scope:WatchAskStatusScope;
 readonly challengeNonce:string;
 readonly proof:unknown;
 readonly signal:AbortSignal;
 readonly authority?:WatchAskOwnerAuthority;
 readonly now?:()=>number;
 }):Promise<Readonly<{assertCurrent:()=>void}>|null> {
 try{
  const time=input.now??Date.now;
  const start=time();
  if(input.signal.aborted||!input.authority||!scopeShape(input.scope)||!envelopeShape(input.proof)||!generation(start))return null;
  const p=input.proof;
  const selected=Object.freeze({...input.scope});
  const proof=Object.freeze({...p,scope:Object.freeze({...p.scope})});
  const expected=canonical(selected);
  if(canonical(proof.scope)!==expected||proof.nonce!==input.challengeNonce)return null;
  bytes(proof.nonce,32);
  const signature=bytes(proof.signature,64);
  const binding=await input.authority.capture(selected,input.signal);
  if(!binding||binding.role!==WATCH_ASK_OWNER_ROLE||!scopeShape(binding.scope)||
     canonical(binding.scope)!==expected||binding.issuer_generation!==proof.issuer_generation||
     !generation(binding.expires_at_ms)||typeof binding.public_spki_b64!=="string"||binding.public_spki_b64.length>128||
     typeof binding.public_spki_sha256!=="string"||!digest.test(binding.public_spki_sha256))return null;
  const pinnedSpki=binding.public_spki_b64, pinnedFingerprint=binding.public_spki_sha256;
  const spki=Uint8Array.from(atob(pinnedSpki),c=>c.charCodeAt(0));
  if(spki.byteLength!==91||base64Encode(spki)!==pinnedSpki||
     fingerprint(await crypto.subtle.digest("SHA-256",spki))!==pinnedFingerprint)return null;
  const expires=binding.expires_at_ms;
  const expectedGeneration=binding.issuer_generation;
  const key=await crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  let last=start;
  const assertCurrent=()=>{
   const at=time();
   if(input.signal.aborted||!generation(at)||at<last||at>=start+maxProofMs||proof.issued_at_ms>start||
      at>=proof.expires_at_ms||proof.expires_at_ms>proof.issued_at_ms+maxProofMs||proof.expires_at_ms>expires||
      binding.expires_at_ms!==expires||binding.issuer_generation!==expectedGeneration||binding.role!==WATCH_ASK_OWNER_ROLE||
      binding.public_spki_b64!==pinnedSpki||binding.public_spki_sha256!==pinnedFingerprint||
      canonical(binding.scope)!==expected)throw Error("watch_ask_owner_proof_unavailable");
   binding.assertCurrent();
   last=at;
  };
  assertCurrent();
  if(!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,Uint8Array.from(signature),
    watchAskOwnerStatusSigningBytes(proof)))return null;
  assertCurrent();
  return Object.freeze({assertCurrent});
 }catch{return null;}
}

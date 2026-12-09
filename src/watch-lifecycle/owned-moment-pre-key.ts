// Read-only protected signer candidate. No route, credentials, token writer,
// Apple challenge, post-key grant, or push capability is created here.
import {base64Url,sha256Hex} from "../crypto";
import {bytes,closed,hex,id} from "../surface-push/issuer-wire";
import {canonical,need} from "../surface-push/wire";
import {boundedWork} from "../watch-moment/service";
import {watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {watchMomentProtectedApplePolicy,watchMomentRole,type ProtectedWatchMomentRelease} from "./moment-recipient-admission";
import {readCurrentWatchMomentFacts} from "./moment-current-facts";
import {readWatchPreferenceAcceptance} from "./preference-acceptance";

export const watchMomentPreKeyAudience="djconnect-watch-moment-protected-pre-key-scope";
const maxScopeMs=30_000;
const maxWorkMs=8_000;
const error="watch_moment_pre_key_scope_unavailable";
const scopeFields=["installation","receiver","incarnation","epoch","key_fingerprint"] as const;
const pairFields=["pair_binding","pair_generation","profile_binding"] as const;
const validTime=(value:unknown):value is number=>typeof value==="number"&&Number.isSafeInteger(value)&&value>0;

interface WatchMomentPreKeyIntent {
 readonly audience:typeof watchMomentPreKeyAudience;
 readonly role:typeof watchMomentRole;
 readonly nonce:string;
}
interface ProtectedWatchMomentCorePair {
 pair_binding:string;
 pair_generation:string;
 profile_binding:string;
}
export interface ProtectedWatchMomentPreKeyAdmission extends WatchMomentPreKeyIntent {
 scope:WatchDispatchScope;
 // All binding coordinates originate from the trusted HA pair/Profile resolver.
 corePair:ProtectedWatchMomentCorePair;
 credentialId:string;
 haUserHash:string;
 deviceId:string;
 registrationId:string;
 apnsTokenSha256:string;
 expectedConsentGeneration?:string;
 release:Readonly<ProtectedWatchMomentRelease>;
 expiresAtMs:number;
 /** Current machine authority, exact pair/Profile and resolved release. */
 assertCurrent():void;
}
interface ProtectedWatchMomentPreKeySignerOptions {
 db:D1Database;
 actor:DurableObjectState;
 namespace:Pick<DurableObjectNamespace,"idFromName">;
 now():number;
 pin:Readonly<{installation:string;generation:string;publicKeySpki:Uint8Array;publicKeySha256:string;expiresAtMs:number}>;
 /** The protected resolver authenticates the opaque Core request, verifies
  * this exact nonce/purpose and independently resolves the current mapping. */
 resolve(admission:unknown,intent:WatchMomentPreKeyIntent,signal:AbortSignal):Promise<ProtectedWatchMomentPreKeyAdmission|null>;
 /** Dedicated protected signing port for the pre-key domain only. */
 sign(transcript:Uint8Array<ArrayBuffer>,signal:AbortSignal):Promise<Uint8Array>;
}

function assert(value:unknown):asserts value{need(value,error,403);}
const encoder=new TextEncoder();
const hexDigest=async(data:Uint8Array<ArrayBuffer>)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",data)),n=>n.toString(16).padStart(2,"0")).join("");
export const watchMomentPreKeyScopeSigningBytes=(payload:unknown)=>encoder.encode(canonical(["DJC-WATCH-MOMENTS-PREKEY-SCOPE-V1",payload]));

export function createProtectedWatchMomentPreKeySigner(selected?:ProtectedWatchMomentPreKeySignerOptions) {
 const options=selected&&Object.freeze({...selected,pin:Object.freeze({...selected.pin,publicKeySpki:Uint8Array.from(selected.pin.publicKeySpki)})});
 return async (submission:unknown,nonce:unknown,signal:AbortSignal)=>{
  if(!options||!(signal instanceof AbortSignal)||signal.aborted)return null;
  try {
   const start=options.now();assert(validTime(start)&&typeof nonce==="string");bytes(nonce,32);
   const {pin}=options;
   id(pin.generation);hex(pin.publicKeySha256);
   assert(validTime(pin.expiresAtMs)&&start<pin.expiresAtMs&&pin.publicKeySpki.length===91);
   const work=AbortSignal.any([signal,AbortSignal.timeout(maxWorkMs)]);
   const intent=Object.freeze({audience:watchMomentPreKeyAudience,role:watchMomentRole,nonce});
   const auth=await boundedWork(options.resolve(submission,intent,work),work);
   assert(auth&&auth.audience===intent.audience&&auth.role===intent.role&&auth.nonce===nonce&&typeof auth.assertCurrent==="function");
   closed(auth.scope,scopeFields);closed(auth.corePair,pairFields);
   const scope=Object.freeze({...auth.scope} as WatchDispatchScope),pair=Object.freeze({...auth.corePair} as ProtectedWatchMomentCorePair);
   const {deviceId,haUserHash,credentialId,registrationId,apnsTokenSha256,expiresAtMs,expectedConsentGeneration}=auth;
   if(expectedConsentGeneration!==undefined)hex(expectedConsentGeneration);
   const release=Object.freeze({...auth.release}),apple=watchMomentProtectedApplePolicy(release);
   assert(scope.installation===pin.installation&&scope.key_fingerprint!==pin.publicKeySha256&&
    /^[a-f0-9]{32}$/.test(pair.profile_binding)&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(pair.pair_generation)&&
    /^djconnect-watchos-[A-Za-z0-9]{12}$/.test(deviceId)&&validTime(expiresAtMs));
   id(credentialId);id(registrationId);hex(haUserHash);hex(pair.pair_binding);hex(apnsTokenSha256);
   const deadline=Math.min(pin.expiresAtMs,expiresAtMs);
   let lastChecked=start;
   const current=()=>{
    const at=options.now();assert(!work.aborted&&validTime(at)&&at>=lastChecked&&at<deadline);
    lastChecked=at;
    const result:unknown=auth.assertCurrent();
    if(result instanceof Promise)void result.catch(()=>{});
    assert(result===undefined);
    return at;
   };
   current();
   const actorName=await watchRestoreActorName(scope);
   assert(actorName&&options.actor.id.equals(options.namespace.idFromName(actorName))&&
    await hexDigest(pin.publicKeySpki)===pin.publicKeySha256);
   const key=await boundedWork(crypto.subtle.importKey("spki",pin.publicKeySpki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]),work);
   const readExact=async()=>{
    current();
    const observed=await boundedWork(readCurrentWatchMomentFacts(options.db,scope,credentialId,haUserHash,deviceId,release.apns_environment),work);
    assert(observed&&observed.id===registrationId&&observed.token_hash===apnsTokenSha256&&observed.realm===release.apns_environment&&
     observed.device===deviceId&&observed.owner===haUserHash&&observed.operation&&observed.body_hash);
    const acceptance=readWatchPreferenceAcceptance(options.actor.storage,scope,observed);
    assert(acceptance&&acceptance.accepted_at_ms<=current());
    return {observed,acceptance};
   };
   const before=await readExact(),{revision,operation,body_hash}=before.observed;
   const consent_generation=await sha256Hex(canonical([revision,operation,body_hash]));
   assert(expectedConsentGeneration===undefined||expectedConsentGeneration===consent_generation);
   const core_binding_sha256=await sha256Hex(canonical(["DJC-WATCH-MOMENTS-PREKEY-PAIR-BINDING-V1",
    [deviceId,scope.installation,pair.pair_binding,pair.pair_generation,pair.profile_binding],registrationId,release.apns_environment,
    apnsTokenSha256,revision,operation,body_hash]));
   const issued_at_ms=current();
   const expires_at_ms=Math.min(issued_at_ms+maxScopeMs,deadline);assert(validTime(expires_at_ms)&&issued_at_ms<expires_at_ms);
   const payload=Object.freeze({version:1,scope:watchMomentRole,state:"pre_key_scope",audience:watchMomentPreKeyAudience,
    installation:scope.installation,receiver:scope.receiver,incarnation:scope.incarnation,epoch:scope.epoch,key_fingerprint:scope.key_fingerprint,
    ha_user_hash:haUserHash,device_id:deviceId,registration_id:registrationId,apns_token_sha256:apnsTokenSha256,
    apns_environment:release.apns_environment,protected_release_receipt_sha256:release.protected_release_receipt_sha256,
    consent_generation,watch_build:release.signed_build,app_attest_environment:apple.app_attest_environment,
    nonce,core_binding_sha256,issuer_generation:pin.generation,issued_at_ms,expires_at_ms});
   const transcript=watchMomentPreKeyScopeSigningBytes(payload);
   const signature=Uint8Array.from(await boundedWork(options.sign(Uint8Array.from(transcript),work),work));
   assert(signature.length===64&&await boundedWork(crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,transcript),work));
   const after=await readExact();
   assert(canonical(before)===canonical(after)&&current()<expires_at_ms);
   return Object.freeze({payload,signature_b64url:base64Url(signature.buffer)});
  }catch{return null;}
 };
}

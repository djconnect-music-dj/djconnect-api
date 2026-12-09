// Stable actor composition for the protected Core port. Not a Worker route,
// service binding declaration, token issuer, or public enrollment mechanism.
import {sha256Hex} from "../crypto";
import {closed,hex,id} from "../surface-push/issuer-wire";
import {canonical,need} from "../surface-push/wire";
import {boundedWork} from "../watch-moment/service";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {createWatchMomentNativeReceiptOwner,createWatchMomentProtectedReceiptReader,decodeWatchMomentNativeProof,decodeWatchMomentNativeReceiptQuery,
 type WatchMomentNativeReceiptOwner,type WatchMomentNativeReceiptSelection,type WatchMomentProtectedReadPin} from "./moment-native-receipt-owner";
import {watchMomentFirstKeyPath,watchMomentRole,watchMomentProtectedApplePolicy,type WatchMomentNativeTrust,type WatchMomentPostKeySigningPort} from "./moment-recipient-admission";

export type WatchMomentFirstKeyAction="challenge"|"register"|"status";
interface FirstKeyIntent {
 readonly role:typeof watchMomentRole;
 readonly action:WatchMomentFirstKeyAction;
 readonly requestSha256:string;
}

/** Produced by protected Core admission and the current Watch pairing resolver,
 * never derived from JSON in the Watch or from the ordinary install bearer.
 * `trust` and the signer are independent protected release/group authority. */
export interface ProtectedWatchMomentFirstKeyAdmission extends FirstKeyIntent {
 scope:WatchDispatchScope;
 credentialId:string;
 haUserHash:string;
 deviceId:string;
 selection:WatchMomentNativeReceiptSelection;
 submitBeforeMs:number;
 trust:Omit<WatchMomentNativeTrust,"grantIssuer">;
}

/** Separate approved issuer configuration, never supplied by the machine or
 * selected from its JSON. The signing service must be authorized for this
 * local verified-Apple continuation and not for arbitrary signed bytes. */
export interface ProtectedWatchMomentPostKeyIssuer extends WatchMomentPostKeySigningPort,WatchMomentProtectedReadPin {
 publicKeySpki:Uint8Array;
}

interface ProtectedWatchMomentFirstKeyOwnerOptions {
 db:D1Database;
 actor:DurableObjectState;
 namespace:Pick<DurableObjectNamespace,"idFromName">;
 now():number;
 postKeyIssuer:ProtectedWatchMomentPostKeyIssuer;
 /** Authenticate the protected Core submission and its exact short-lived intent
  * before returning the exact current stable owner/Watch mapping. The value in
  * `admission` is opaque, not a verified principal or a method to pick an actor. */
 authorize(admission:unknown,intent:FirstKeyIntent,signal:AbortSignal):Promise<ProtectedWatchMomentFirstKeyAdmission|null>;
}

const stale="watch_moment_first_key_unavailable";
const maxSubmitMs=30_000;
function assert(value:unknown):asserts value {need(value,stale,403);}
const selectionFields=["consent_generation","registration_id","apns_token_sha256","apns_environment","protected_release_receipt_sha256"] as const;
const scopeFields=["installation","receiver","incarnation","epoch","key_fingerprint"] as const;

function synchronous(result:unknown) {
 if(result===undefined)return;
 if(result instanceof Promise)void result.catch(()=>{});
 need(false,stale,403);
}

/** Digest of the *Core-to-owner* intent, not the Apple challenge transcript. */
export const watchMomentFirstKeyIntentSha256=(action:WatchMomentFirstKeyAction,value:unknown)=>
 sha256Hex(canonical(["DJC-WATCH-MOMENTS-CORE-PORT-V1","POST",watchMomentFirstKeyPath,watchMomentRole,action,value]));

export function createProtectedWatchMomentFirstKeyOwner(selected?:ProtectedWatchMomentFirstKeyOwnerOptions) {
 const options=selected?.postKeyIssuer?.publicKeySpki instanceof Uint8Array?Object.freeze({...selected,postKeyIssuer:
  Object.freeze({...selected.postKeyIssuer,publicKeySpki:Uint8Array.from(selected.postKeyIssuer.publicKeySpki)})}):undefined;
 async function run<T>(admission:unknown,action:WatchMomentFirstKeyAction,value:unknown,signal:AbortSignal,
  submit:(owner:WatchMomentNativeReceiptOwner,selection:Readonly<WatchMomentNativeReceiptSelection>,work:AbortSignal)=>Promise<T|null>):Promise<T|null> {
  if(!options||!(signal instanceof AbortSignal)||signal.aborted)return null;
  try {
   const entered=options.now();
   assert(Number.isSafeInteger(entered)&&entered>0);
   const authSignal=AbortSignal.any([signal,AbortSignal.timeout(maxSubmitMs)]);
   const requestSha256=await watchMomentFirstKeyIntentSha256(action,value);
   const intent=Object.freeze({role:watchMomentRole,action,requestSha256});
   authSignal.throwIfAborted();
   const issuer=options.postKeyIssuer;
   hex(issuer.publicKeySha256);
   assert(issuer.publicKeySpki.length===91&&typeof issuer.assertCurrent==="function"&&typeof issuer.sign==="function"&&
    Number.isSafeInteger(issuer.expiresAtMs)&&entered<issuer.expiresAtMs);
   const spkiHash=Array.from(new Uint8Array(await boundedWork(crypto.subtle.digest("SHA-256",issuer.publicKeySpki),authSignal)),b=>b.toString(16).padStart(2,"0")).join("");
   assert(spkiHash===issuer.publicKeySha256);
   const grantIssuer=await boundedWork(crypto.subtle.importKey("spki",issuer.publicKeySpki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]),authSignal);
   const resolved=await boundedWork(options.authorize(admission,intent,authSignal),authSignal);
   const at=options.now();
   assert(resolved&&resolved.role===watchMomentRole&&resolved.action===action&&resolved.requestSha256===requestSha256&&
    Number.isSafeInteger(at)&&at>=entered&&Number.isSafeInteger(resolved.submitBeforeMs)&&
    at<resolved.submitBeforeMs&&resolved.submitBeforeMs-entered<=maxSubmitMs);
   closed(resolved.scope,scopeFields);
   const scope=Object.freeze({...resolved.scope} as WatchDispatchScope),cutoff=resolved.submitBeforeMs;
   assert(watchDispatchScopeBinding(scope)&&scope.installation===issuer.installation&&scope.key_fingerprint!==issuer.publicKeySha256);
   id(resolved.credentialId);hex(resolved.haUserHash);
   assert(typeof resolved.deviceId==="string"&&/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(resolved.deviceId));
   closed(resolved.selection,selectionFields);
   const selection=Object.freeze({...resolved.selection} as WatchMomentNativeReceiptSelection);
   id(selection.registration_id);hex(selection.apns_token_sha256);hex(selection.consent_generation);hex(selection.protected_release_receipt_sha256);
   assert(resolved.trust&&typeof resolved.trust.assertCurrent==="function");
   const trust=Object.freeze({...resolved.trust,release:Object.freeze({...resolved.trust.release})});
   watchMomentProtectedApplePolicy(trust.release);
   assert(selection.apns_environment===trust.release.apns_environment&&
    selection.protected_release_receipt_sha256===trust.release.protected_release_receipt_sha256);
   if(action==="status")assert(decodeWatchMomentNativeReceiptQuery(value).consent_generation===selection.consent_generation);
   const credentialId=resolved.credentialId,haUserHash=resolved.haUserHash,deviceId=resolved.deviceId;
   const work=AbortSignal.any([authSignal,AbortSignal.timeout(cutoff-at)]);
   let lastChecked=at;
   const current=()=>{
    const now=options.now();
    assert(!work.aborted&&Number.isSafeInteger(now)&&now>=lastChecked&&now<Math.min(cutoff,issuer.expiresAtMs));
    lastChecked=now;
    synchronous(trust.assertCurrent());synchronous(issuer.assertCurrent());
   };
   current();
   const name=await watchRestoreActorName(scope);
   assert(name&&options.actor.id.equals(options.namespace.idFromName(name)));
   current();
   const receiptScope={db:options.db,actor:options.actor,namespace:options.namespace,scope,credentialId,haUserHash,deviceId,
    trust:{...trust,assertCurrent:current},now:options.now};
   const readerPin={installation:issuer.installation,publicKeySha256:issuer.publicKeySha256,expiresAtMs:issuer.expiresAtMs,
    assertCurrent:issuer.assertCurrent};
   const owner:WatchMomentNativeReceiptOwner=action==="status"?Object.freeze({
    status:createWatchMomentProtectedReceiptReader({...receiptScope,issuer:readerPin}).status,
    challenge:async()=>null,register:async()=>null,invalidate:async()=>false,
   }):createWatchMomentNativeReceiptOwner({...receiptScope,trust:{...receiptScope.trust,grantIssuer},postKeyIssuer:{...readerPin,
    sign(transcript,signal){current();return issuer.sign(transcript,signal);}}});
   const result=await submit(owner,selection,work);
   current();
   return result;
  }catch{return null;}
 }
 return Object.freeze({
  challenge(admission:unknown,signal:AbortSignal) {
   return run(admission,"challenge",null,signal,(owner,scope,work)=>owner.challenge(work,scope));
  },
  async register(admission:unknown,value:unknown,signal:AbortSignal) {
   try {
    const proof=decodeWatchMomentNativeProof(value);
    return await run(admission,"register",proof,signal,(owner,scope,work)=>owner.register(proof,work,scope));
   }catch{return null;}
  },
  async status(admission:unknown,value:unknown,signal:AbortSignal) {
   try {
    const query=Object.freeze({...decodeWatchMomentNativeReceiptQuery(value)});
    return await run(admission,"status",query,signal,(owner,scope,work)=>owner.status(query,work,scope));
   }catch{return null;}
  },
 });
}

// Named private actor composition only. No Worker/default/service binding is
// wired to this code. An independently authorized HA-dev transport is injected.
import type {Fetcher} from "../apns";
import {sha256Hex} from "../crypto";
import {bytes,closed,hex,id} from "../surface-push/issuer-wire";
import {canonical,need,SurfaceError} from "../surface-push/wire";
import type {AppEnv} from "../types";
import {boundedWork} from "../watch-moment/service";
import {decodeEvent,MomentError} from "../watch-moment/wire";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {createWatchMomentProtectedReceiptReader,decodeWatchMomentNativeProof,decodeWatchMomentNativeReceiptQuery,
 type WatchMomentNativeReceiptSelection,type WatchMomentProtectedReadPin} from "./moment-native-receipt-owner";
import {watchMomentProtectedApplePolicy,watchMomentRole,type ProtectedWatchMomentRelease} from "./moment-recipient-admission";
import {createOwnedWatchMomentChannel} from "./owned-moment-channel";
import {createProtectedWatchMomentFirstKeyOwner,type ProtectedWatchMomentPostKeyIssuer} from "./owned-moment-first-key";
import {createProtectedWatchMomentPreKeySigner,watchMomentPreKeyAudience} from "./owned-moment-pre-key";

export const protectedWatchMomentDispatchAudience="djconnect-watch-moment-private-actor-v1";
const scopeFields=["installation","receiver","incarnation","epoch","key_fingerprint"] as const;
const pairFields=["pair_binding","pair_generation","profile_binding"] as const;
const selectionFields=["consent_generation","registration_id","apns_token_sha256","apns_environment","protected_release_receipt_sha256"] as const;
const actions=["pre_key_scope","native_challenge","native_register","native_status","publication_challenge","publication_dispatch"] as const;
export type ProtectedWatchMomentAction=(typeof actions)[number];
const maxWorkMs=8_000;
const maxAdmissionMs=30_000;
const headers={"cache-control":"no-store","x-content-type-options":"nosniff"};
const unavailable=()=>Response.json({error:"watch_moment_private_actor_unavailable"},{status:403,headers});
const unknown=()=>Response.json({error:"watch_moment_outcome_unknown"},{status:503,headers});
const timestamp=(value:unknown):value is number=>typeof value==="number"&&Number.isSafeInteger(value)&&value>0;

interface ActorIntent {
 readonly audience:typeof protectedWatchMomentDispatchAudience;
 readonly role:typeof watchMomentRole;
 readonly action:ProtectedWatchMomentAction;
 readonly requestSha256:string;
}
interface ProtectedWatchMomentPair {
 pair_binding:string;
 pair_generation:string;
 profile_binding:string;
}
/** Only the independently reviewed auth resolver may produce this mapping.
 * The credential is a registry ID, not an HA/install token or API secret. */
export interface ProtectedWatchMomentActorAdmission extends ActorIntent {
 scope:WatchDispatchScope;
 corePair:ProtectedWatchMomentPair;
 credentialId:string;
 haUserHash:string;
 deviceId:string;
 selection:WatchMomentNativeReceiptSelection;
 submitBeforeMs:number;
 assertCurrent():void;
}
type PreKeyOptions=NonNullable<Parameters<typeof createProtectedWatchMomentPreKeySigner>[0]>;
type RotationBinding=Readonly<Pick<ProtectedWatchMomentActorAdmission,"scope"|"corePair"|"credentialId"|"haUserHash"|"deviceId"|"selection">>;

interface ProtectedWatchMomentActorOptions {
 // These are preselected by reviewed deployment qualification, never a body.
 installation:string;
 actor:DurableObjectState;
 namespace:DurableObjectNamespace;
 env:AppEnv;
 release:Readonly<ProtectedWatchMomentRelease>;
 now():number;
 providerFetch:Fetcher;
 preKey:Pick<PreKeyOptions,"pin">&Partial<Pick<PreKeyOptions,"sign">>;
 postKeyIssuer:WatchMomentProtectedReadPin&Partial<Pick<ProtectedWatchMomentPostKeyIssuer,"publicKeySpki"|"sign">>;
 authenticate(opaque:unknown,intent:Readonly<ActorIntent>,signal:AbortSignal):Promise<ProtectedWatchMomentActorAdmission|null>;
 assertRotationCurrent(binding:RotationBinding):void;
 assertReleaseCurrent(release:Readonly<ProtectedWatchMomentRelease>):void;
}

function synchronous(result:unknown) {
 if(result instanceof Promise)void result.catch(()=>{});
 need(result===undefined);
}
function decodeInput(action:ProtectedWatchMomentAction,value:unknown) {
 switch(action){
  case "pre_key_scope":need(typeof value==="string");bytes(value,32);return value;
  case "native_challenge":need(value===null);return null;
  case "native_register":return decodeWatchMomentNativeProof(value);
  case "native_status":return Object.freeze({...decodeWatchMomentNativeReceiptQuery(value)});
  case "publication_challenge":return Object.freeze(decodeEvent(value));
  case "publication_dispatch":{
   closed(value,["event","challenge","signature"]);
   need(typeof value.challenge==="string"&&typeof value.signature==="string");
   bytes(value.challenge,32);bytes(value.signature,64);
   return Object.freeze({event:Object.freeze(decodeEvent(value.event)),challenge:value.challenge,signature:value.signature});
  }
 }
}
export const protectedWatchMomentActorRequestSha256=(action:ProtectedWatchMomentAction,value:unknown)=>
 sha256Hex(canonical(["DJC-WATCH-MOMENTS-PRIVATE-ACTOR-V1",protectedWatchMomentDispatchAudience,watchMomentRole,action,decodeInput(action,value)]));

/** Executable inside the selected stable actor. The default has only a denial;
 * no callers, network listeners, protected pins or external signer are configured. */
export function createProtectedWatchMomentActorDispatcher(selected?:ProtectedWatchMomentActorOptions) {
 const options=selected?.preKey?.pin?.publicKeySpki instanceof Uint8Array&&selected.postKeyIssuer&&
  Object.freeze({...selected,env:Object.freeze({...selected.env}),release:Object.freeze({...selected.release}),
   preKey:Object.freeze({...selected.preKey,pin:Object.freeze({...selected.preKey.pin,publicKeySpki:Uint8Array.from(selected.preKey.pin.publicKeySpki)})}),
   postKeyIssuer:Object.freeze({...selected.postKeyIssuer,publicKeySpki:selected.postKeyIssuer.publicKeySpki&&Uint8Array.from(selected.postKeyIssuer.publicKeySpki)})});
 return Object.freeze({
  async watchMoment(opaque:unknown,action:unknown,body:unknown,signal:AbortSignal) {
   if(!options||typeof options.authenticate!=="function"||typeof options.providerFetch!=="function"||
    typeof options.assertRotationCurrent!=="function"||typeof options.assertReleaseCurrent!=="function"||
    !(signal instanceof AbortSignal)||signal.aborted||typeof action!=="string"||!(actions as readonly string[]).includes(action))return unavailable();
   let forwarded=false,guard:(()=>void)|undefined;
   try {
    const begin=options.now();need(timestamp(begin));
    const work=AbortSignal.any([signal,AbortSignal.timeout(maxWorkMs)]),chosen=action as ProtectedWatchMomentAction;
    const value=decodeInput(chosen,body);
    const intent=Object.freeze({audience:protectedWatchMomentDispatchAudience,role:watchMomentRole,action:chosen,
     requestSha256:await protectedWatchMomentActorRequestSha256(chosen,value)});
    const admitted=await boundedWork(options.authenticate(opaque,intent,work),work);
    need(admitted&&admitted.audience===intent.audience&&admitted.role===intent.role&&admitted.action===intent.action&&
     admitted.requestSha256===intent.requestSha256&&timestamp(admitted.submitBeforeMs)&&admitted.submitBeforeMs-begin<=maxAdmissionMs&&
     typeof admitted.assertCurrent==="function");
    closed(admitted.scope,scopeFields);closed(admitted.corePair,pairFields);closed(admitted.selection,selectionFields);
    const scope=Object.freeze({...admitted.scope} as WatchDispatchScope),corePair=Object.freeze({...admitted.corePair} as ProtectedWatchMomentPair);
    const selection=Object.freeze({...admitted.selection} as WatchMomentNativeReceiptSelection);
    const {credentialId,haUserHash,deviceId,submitBeforeMs,assertCurrent}=admitted;
    need(watchDispatchScopeBinding(scope)&&scope.installation===options.installation&&/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(deviceId));
    id(credentialId);id(selection.registration_id);hex(selection.apns_token_sha256);hex(selection.consent_generation);hex(haUserHash);hex(corePair.pair_binding);
    need(/^[a-f0-9]{32}$/.test(corePair.profile_binding)&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(corePair.pair_generation));
    watchMomentProtectedApplePolicy(options.release);
    need(selection.apns_environment===options.release.apns_environment&&selection.protected_release_receipt_sha256===options.release.protected_release_receipt_sha256);
    const preKey=options.preKey,postKey=options.postKeyIssuer;
    need(preKey?.pin&&postKey&&preKey.pin.installation===options.installation&&postKey.installation===options.installation&&
     preKey.pin.publicKeySha256!==postKey.publicKeySha256&&preKey.pin.publicKeySha256!==scope.key_fingerprint&&postKey.publicKeySha256!==scope.key_fingerprint);
    hex(preKey.pin.publicKeySha256);hex(postKey.publicKeySha256);
    const scopePin=Object.freeze({scope,corePair,credentialId,haUserHash,deviceId,selection});
    let last=begin;
    guard=()=>{
     const at=options.now();need(timestamp(at)&&at>=last&&at<submitBeforeMs&&!work.aborted);
     last=at;
     synchronous(assertCurrent());synchronous(options.assertRotationCurrent(scopePin));synchronous(options.assertReleaseCurrent(options.release));
    };
    guard();
    const actorName=await watchRestoreActorName(scope);
    need(actorName&&options.actor.id.equals(options.namespace.idFromName(actorName)));
    guard();
    // Each lower-level owner repeats purpose-specific checks. The handle is
    // request-local; an outer admitted body cannot be substituted at this seam.
    const invocation=Object.freeze({});
    const base={db:options.env.DB,actor:options.actor,namespace:options.namespace,scope,credentialId,haUserHash,deviceId,
     trust:{release:options.release,assertCurrent:guard},now:options.now};
    let result:unknown;
    if(chosen==="pre_key_scope"){
     need(typeof value==="string"&&typeof preKey.sign==="function");
     const pre=createProtectedWatchMomentPreKeySigner({db:base.db,actor:base.actor,namespace:base.namespace,now:base.now,pin:preKey.pin,sign:preKey.sign,
      async resolve(handle,sealing){
       if(handle!==invocation||sealing.audience!==watchMomentPreKeyAudience||sealing.role!==watchMomentRole||sealing.nonce!==value)return null;
       guard!();return {...sealing,scope,corePair,credentialId,haUserHash,deviceId,registrationId:selection.registration_id,
        apnsTokenSha256:selection.apns_token_sha256,expectedConsentGeneration:selection.consent_generation,release:options.release,
        expiresAtMs:submitBeforeMs,assertCurrent:guard!};
      }});
     const seal=await pre(invocation,value,work);
     // The resolver consent generation is independent of the Watch input;
     // only accept a seal for that exact, separately checked current choice.
     result=seal?.payload.consent_generation===selection.consent_generation?seal:null;
    }else if(chosen==="native_challenge"||chosen==="native_register"){
     const subAction=chosen==="native_challenge"?"challenge":"register";
     const {publicKeySpki,sign}=postKey;need(publicKeySpki instanceof Uint8Array&&typeof sign==="function");
     const owner=createProtectedWatchMomentFirstKeyOwner({db:base.db,actor:base.actor,namespace:base.namespace,now:base.now,postKeyIssuer:{...postKey,publicKeySpki,sign},
      async authorize(handle,sub){
       if(handle!==invocation||sub.action!==subAction||sub.role!==watchMomentRole)return null;
       guard!();return {...sub,scope,credentialId,haUserHash,deviceId,selection,submitBeforeMs,trust:base.trust};
      }});
     forwarded=subAction==="register";
     result=subAction==="challenge"?await owner.challenge(invocation,work):await owner.register(invocation,value,work);
    }else {
     // No signer, private key or grant supplier crosses into status/dispatch.
     const issuer={installation:postKey.installation,publicKeySha256:postKey.publicKeySha256,expiresAtMs:postKey.expiresAtMs,assertCurrent:postKey.assertCurrent};
     const reader=createWatchMomentProtectedReceiptReader({...base,issuer,expectedSelection:selection});
     if(chosen==="native_status")result=await reader.status(value,work,selection);
     else {
      const event=decodeEvent(chosen==="publication_dispatch"?(value as {event:unknown}).event:value);
      need(event.ha_install_id===scope.installation&&event.device_id===deviceId&&event.ha_user_hash===haUserHash);
      const publication=createOwnedWatchMomentChannel({env:options.env,actor:options.actor,namespace:options.namespace,scope,
       nativeReceipts:reader,assertAuthorityCurrent:guard,now:options.now},options.providerFetch);
      forwarded=chosen==="publication_dispatch";
      result=chosen==="publication_challenge"?await publication.challenge(value,work):await publication.dispatch(value,work);
     }
    }
    guard();
    return result?Response.json(result,{headers}):unavailable();
   }catch(error){
    if(forwarded){
     try {guard?.();}catch{return unknown();}
     if(!(error instanceof SurfaceError||error instanceof MomentError)||error.status>=500)return unknown();
    }
    return unavailable();
   }
  },
 });
}

/** Importing this candidate never mounts a public path. */
export default {fetch:()=>new Response(null,{status:404})};

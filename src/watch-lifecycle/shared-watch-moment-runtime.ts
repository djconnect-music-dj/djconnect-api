/** Private enrollment plus native alert composition; never mount HTTP routes. */
import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import type { Fetcher } from "../apns";
import { base64Url, sha256Hex } from "../crypto";
import { bytes } from "../surface-push/issuer-wire";
import { canonical, parseStrictJson } from "../surface-push/wire";
import { boundedWork, momentAlertTopics } from "../watch-moment/service";
import {decodeEvent} from "../watch-moment/wire";
import type { AppEnv } from "../types";
import { watchDispatchScopeBinding, watchRestoreActorName, type WatchDispatchScope } from "./dispatch-identity";
import { createWatchMomentProtectedReceiptReader, decodeWatchMomentNativeReceiptQuery, readDurableWatchMomentRecipient } from "./moment-native-receipt-owner";
import { readWatchPreferenceAcceptance } from "./preference-acceptance";
import { openSharedWatchAdmissionJournal } from "./shared-watch-admission-journal";
import { WatchRestoreAuthority } from "./restore-authority";
import { readCurrentWatchMomentFacts } from "./moment-current-facts";
import { watchMomentProtectedApplePolicy, watchMomentRole, type ProtectedWatchMomentRelease } from "./moment-recipient-admission";
import {
 runSharedWatchEnrollment, type SharedWatchEnrollmentAuthority,
 type VerifiedWatchInstallProof,
} from "./protected-shared-watch-enrollment";
import {createProjectWatchReleaseAuthority,type ProjectWatchReleaseIssuer} from "./project-watch-release";
import { createSharedWatchPublication } from "./protected-shared-watch-publication";
import {validWatchMachineActionWire,watchMachineEnrollmentActions as enrollmentActions,
 watchMachinePublicationActions as publicationActions,type WatchMachineEnvelope} from "./shared-watch-machine-ingress";
import {
 protectedWatchMomentActorRequestSha256, protectedWatchMomentDispatchAudience, type ProtectedWatchMomentActorAdmission,
} from "./protected-moment-dispatcher";

type Intent = Pick<ProtectedWatchMomentActorAdmission,"audience"|"role"|"action"|"requestSha256">;
type MachineIntent = Omit<Intent,"action"> & {action:Intent["action"]|"owner_snapshot"};
type MachineProof = Omit<VerifiedWatchInstallProof,"action"> & {action:MachineIntent["action"]};
type Pin = NonNullable<Awaited<ReturnType<SharedWatchEnrollmentAuthority["selectCurrent"]>>>["pinned"];
type ActorConfig = NonNullable<ReturnType<SharedWatchEnrollmentAuthority["actorConfig"]>>;
type Proof = {version:1; installation:string; credential_id:string; machine_generation:number;
 action:MachineIntent["action"]; request_sha256:string; issued_at_ms:number; submit_before_ms:number};
type Owner = {installation:string; receiver:string; incarnation:string; epoch:number; key_fingerprint:string;
 pair_binding:string; pair_generation:string; profile_binding:string; ha_user_hash:string; device_id:string;
 realm:"sandbox"|"production"; signed_build:string; release_receipt_sha256:string; expires_ms:number; public_spki_hex:string};

type ReleaseAuthority = Readonly<{role:typeof watchMomentRole; release:ProtectedWatchMomentRelease; expiresAtMs:number; assertCurrent():void}>;
interface ReviewedWatchRuntime {
 // Must come from the independent role-qualified signed Watch release intake,
 // not the supplied digest, a Widget extension, an HA setting, or a caller.
 readRelease(digest:string, signal:AbortSignal):Promise<ReleaseAuthority|null>;
 // Synchronous control-plane fence; require revalidation in the selected actor.
 // Negative mutations must latch in that SAME actor before becoming observable.
 captureOwnerFence(identity:Readonly<Pin>, pair:Readonly<ProtectedWatchMomentActorAdmission["corePair"]>): (()=>void)|null;
 captureRegistrationFence(admitted:Readonly<ProtectedWatchMomentActorAdmission>,nonceSha256:string): (()=>void)|null;
 actorConfig(state: DurableObjectState, pin:Readonly<Pin>, release:Readonly<ProtectedWatchMomentRelease>):ActorConfig|null;
 ownerSnapshotSigner: {
  publicKeySpki:Uint8Array<ArrayBuffer>;
  assertCurrent():void;
  sign(bytes:Uint8Array<ArrayBuffer>,signal:AbortSignal):Promise<Uint8Array>;
 };
 assertEnabled():void;
 providerFetch:Fetcher;
}
export interface WatchRuntimeActor extends Rpc.DurableObjectBranded {
 watchEnrollment(proof:unknown,action:unknown,body:unknown):Promise<Response>;
 watchPublication(proof:unknown,action:unknown,body:unknown):Promise<Response>;
 watchOwnerSnapshot(proof:unknown,body:unknown):Promise<Response>;
}
type ServingEnv = AppEnv & { WATCH_MOMENTS_OWNER?: DurableObjectNamespace<WatchRuntimeActor> };
const id = /^[A-Za-z0-9._~-]{1,160}$/;
const digest = /^[a-f0-9]{64}$/;
const watchID = /^djconnect-watchos-[A-Za-z0-9]{12}$/;
const headers = {"cache-control":"no-store","x-content-type-options":"nosniff"};
const denied = () => Response.json({error:"watch_moment_private_actor_unavailable"},{status:403,headers});
const unknown = () => Response.json({error:"watch_moment_outcome_unknown"},{status:503,headers});
const closedHttp = () => new Response(null,{status:404,headers});
function current(run:()=>void) {
 const result:unknown=run();
 if(result===undefined)return;
 if(result instanceof Promise)void result.catch(()=>{});
 throw Error("watch_authority_not_current");
}
export const sharedWatchMachineSigningBytes = (proof:unknown) => Uint8Array.from(new TextEncoder().encode(canonical([
 "DJC-WATCH-MOMENTS-CORE-MACHINE-PROOF-V1",protectedWatchMomentDispatchAudience,watchMomentRole,proof,
])));
const bytesSha256=async(value:Uint8Array<ArrayBuffer>)=>Array.from(
 new Uint8Array(await crypto.subtle.digest("SHA-256",value)),b=>b.toString(16).padStart(2,"0"),
).join("");
function decodeProof(opaque:string,intent:Readonly<MachineIntent>,now:number) {
 if(opaque.length>4096)return null;
 const [,data,sig,extra]=opaque.split(".");
 if(!opaque.startsWith("v1.")||!data||data.length>2048||!sig||extra!==undefined||!/^[A-Za-z0-9_-]+$/.test(data))return null;
 const raw=Uint8Array.from(atob(data.replaceAll("-","+").replaceAll("_","/")),c=>c.charCodeAt(0));
 const canonicalBase64=btoa(String.fromCharCode(...raw)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
 if(canonicalBase64!==data)return null;
 const text=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(raw);
 const p=parseStrictJson(text) as Partial<Proof>;
 if(!p||typeof p!=="object"||canonical(p)!==text||Object.keys(p).length!==8||
  p.version!==1||typeof p.installation!=="string"||!id.test(p.installation)||
  typeof p.credential_id!=="string"||!id.test(p.credential_id)||
  typeof p.machine_generation!=="number"||!Number.isSafeInteger(p.machine_generation)||p.machine_generation<1||
  intent.audience!==protectedWatchMomentDispatchAudience||intent.role!==watchMomentRole||p.action!==intent.action||
  p.request_sha256!==intent.requestSha256||!digest.test(p.request_sha256)||
  typeof p.issued_at_ms!=="number"||!Number.isSafeInteger(p.issued_at_ms)||p.issued_at_ms>now||
  typeof p.submit_before_ms!=="number"||!Number.isSafeInteger(p.submit_before_ms)||p.submit_before_ms<=now||
  p.submit_before_ms-p.issued_at_ms>30_000)return null;
 return {p:p as Proof, signature:Uint8Array.from(bytes(sig,64))};
}

export const sharedWatchOwnerSnapshotSigningBytes=(payload:unknown)=>Uint8Array.from(new TextEncoder().encode(canonical([
 "DJC-WATCH-MOMENTS-OWNER-SNAPSHOT-V1",payload,
])));
function ownerSnapshotRequest(wire:unknown) {
 if(typeof wire!=="string"||wire.length>256)return null;
 const value=parseStrictJson(wire) as {version:1;device_id:string;client_nonce:string};
 if(!value||typeof value!=="object"||Object.keys(value).length!==3||value.version!==1||
  !watchID.test(value.device_id)||typeof value.client_nonce!=="string"||canonical(value)!==wire)return null;
 bytes(value.client_nonce,32);
 return value;
}
export const sharedWatchOwnerRequestDigest=(body:unknown)=>sha256Hex(canonical([
 "DJC-WATCH-MOMENTS-OWNER-SNAPSHOT-REQUEST-V1",protectedWatchMomentDispatchAudience,watchMomentRole,"owner_snapshot",body,
]));

/** Authenticate request-to-owner coordinates for routing, not admission. */
async function verifyExactProofOwner(db:D1Database,p:Proof,signature:Uint8Array<ArrayBuffer>,now:number):Promise<Owner|null> {
 const rows=await db.prepare(`SELECT o.*,i.public_spki_hex FROM shared_watch_moment_owners_v1 o
   JOIN install_tokens c ON c.id=o.credential_id AND c.ha_install_id=o.installation AND c.disabled=0
   AND (c.ha_user_hash IS NULL OR c.ha_user_hash=o.ha_user_hash)
   JOIN watch_lifecycle_issuer i ON i.installation=o.installation AND i.epoch=o.epoch
   AND i.key_fingerprint=o.key_fingerprint AND i.active=1 AND i.scope='watch-lifecycle'
   WHERE o.installation=? AND o.credential_id=? AND o.machine_generation=? AND o.retired=0
  AND o.expires_ms>? AND NOT EXISTS(SELECT 1 FROM shared_watch_moment_owners_v1 x
    WHERE x.installation=o.installation AND x.credential_id=o.credential_id AND x.retired=0
   AND x.machine_generation<>o.machine_generation) LIMIT 2`)
  .bind(p.installation,p.credential_id,p.machine_generation,now).all<Owner>();
 const row=rows.results[0];
 if(rows.results.length!==1||!row||!/^[a-f0-9]{182}$/.test(row.public_spki_hex)||
    !watchID.test(row.device_id)||!digest.test(row.release_receipt_sha256))return null;
 const spki=Uint8Array.from(row.public_spki_hex.match(/../g)!,part=>parseInt(part,16));
 const fingerprint=await bytesSha256(spki);
 if(fingerprint!==row.key_fingerprint)return null;
 const key=await crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
 if(!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,sharedWatchMachineSigningBytes(p)))return null;
 return row;
}

async function verifiedRoute(env:ServingEnv, action:WatchMachineEnvelope["action"],
 opaque:string, wire:string, signal:AbortSignal) {
 const begin=Date.now();
 const body=action==="owner_snapshot"?ownerSnapshotRequest(wire):parseStrictJson(wire);
 if(action==="owner_snapshot"&&!body)return null;
 const intent={audience:protectedWatchMomentDispatchAudience,role:watchMomentRole,action,
  requestSha256:action==="owner_snapshot"?await sharedWatchOwnerRequestDigest(body):
   await protectedWatchMomentActorRequestSha256(action,body)} as const;
 const decoded=decodeProof(opaque,intent,begin);
 if(!decoded||signal.aborted)return null;
 const {p,signature}=decoded;
 const owner=await boundedWork(verifyExactProofOwner(env.DB,p,signature,begin),signal);
 if(!owner)return null;
 if(action==="owner_snapshot" && (body as {device_id:string}).device_id!==owner.device_id)return null;
 if(action==="publication_challenge"||action==="publication_dispatch"){
  const event=decodeEvent(action==="publication_dispatch"?(body as {event:unknown}).event:body);
  if(event.ha_install_id!==owner.installation||event.ha_user_hash!==owner.ha_user_hash||event.device_id!==owner.device_id)return null;
 }
 const name=await watchRestoreActorName({installation:owner.installation,receiver:owner.receiver,
  incarnation:owner.incarnation,epoch:owner.epoch,key_fingerprint:owner.key_fingerprint});
 const until=Math.min(p.submit_before_ms,owner.expires_ms),now=Date.now();
 if(!name||!Number.isSafeInteger(until)||signal.aborted||now<begin||now>=until)return null;
 return {name,until,proof:p};
}

/** Private broker routing/replay coordinates only. These contain no owner
 * currentness callback, release grant, or authority to enter the provider. */
export function createWatchBrokerRoutePreflight(env:ServingEnv) {
 return async(envelope:WatchMachineEnvelope,signal:AbortSignal)=>{
  try {
   const {action,proof,wire}=envelope;
   if(typeof proof!=="string"||proof.length>4096||!validWatchMachineActionWire(action,wire))return null;
   const route=await verifiedRoute(env,action,proof,wire,signal);
   if(!route)return null;
   const p=route.proof;
   const scopeSha256=await sha256Hex(canonical(["DJC-WATCH-BROKER-SCOPE-V1",p.installation,p.credential_id,p.machine_generation]));
   const replaySha256=await sha256Hex(canonical(["DJC-WATCH-BROKER-REPLAY-V1",scopeSha256,action,p.request_sha256]));
   if(signal.aborted||Date.now()>=route.until)return null;
   return Object.freeze({kind:"watch-machine-routing-only" as const,scopeSha256,replaySha256,expiresAtMs:route.until});
  }catch{return null;}
 };
}

/** Private transport. D1 is only an authenticated routing directory: the
 * named actor repeats the complete proof/release/lease checks in-process and
 * alone owns any effect or terminal body. No RPC returns an admission token. */
export function createRoutingOnlyWatchMomentRpc(env:ServingEnv) {
 return async(kind:"enrollment"|"publication"|"snapshot", opaque:unknown, action:unknown, wire:unknown):Promise<Response>=>{
  let mutatingAttempted=false;
  try {
   const ns=env.WATCH_MOMENTS_OWNER;
   if(!ns||typeof opaque!=="string"||opaque.length>4096||typeof wire!=="string"||
    !validWatchMachineActionWire(action,wire)||
    (kind==="snapshot"?action!=="owner_snapshot":kind==="enrollment"?
      !enrollmentActions.includes(action as typeof enrollmentActions[number]):
      kind==="publication"?!publicationActions.includes(action as typeof publicationActions[number]):true))return denied();
   const signal=AbortSignal.timeout(8_000);
   const target=await verifiedRoute(env,action as WatchMachineEnvelope["action"],opaque,wire,signal);
   if(!target||signal.aborted||Date.now()>=target.until)return denied();
   const actor=ns.get(ns.idFromName(target.name));
   mutatingAttempted=action==="native_challenge"||action==="native_register"||
    action==="publication_challenge"||action==="publication_dispatch";
   const response=await boundedWork(kind==="snapshot"?actor.watchOwnerSnapshot(opaque,wire):
    kind==="publication"?actor.watchPublication(opaque,action,wire):actor.watchEnrollment(opaque,action,wire),signal);
   // No route-level assumption about revocation. A late ambiguous mutation is
   // not safe to retry; only the actor can reconcile its actual outcome.
   if(signal.aborted||Date.now()>=target.until)return mutatingAttempted?unknown():denied();
   return response;
  }catch{return mutatingAttempted?unknown():denied();}
 };
}

export function createD1WatchMomentAuthority(env:ServingEnv,ports:ReviewedWatchRuntime,
 actorState?: DurableObjectState) {
 if(!env.WATCH_MOMENTS_OWNER)return null;
 const namespace=env.WATCH_MOMENTS_OWNER as unknown as SharedWatchEnrollmentAuthority["namespace"];
 // Proof object and release pin are request-local. Never store callbacks or
 // trusted claims from one invocation in the Worker global scope.
 const snapshots=new WeakMap<object,{row:Owner;release:ReleaseAuthority}>();
 // A pin may be copied by lower-level admission; reconstruct its immutable
 // coordinates locally, while retaining only a SINGLE resolved release.
 let actorRelease:{key:string; release:Readonly<ProtectedWatchMomentRelease>}|null=null;
 const pinKey=(pin:Readonly<Pin>)=>canonical([watchDispatchScopeBinding(pin.scope),pin.credentialId,pin.machineGeneration,pin.deviceId,pin.realm,pin.releaseReceiptSha256]);
 async function verify(opaque:string,intent:Readonly<MachineIntent>,signal:AbortSignal):Promise<MachineProof|null> {
   try {
    current(ports.assertEnabled);
    const now=Date.now(),decoded=decodeProof(opaque,intent,now);
    if(!decoded||signal.aborted)return null;
    const {p,signature}=decoded;
    const row=await verifyExactProofOwner(env.DB,p,signature,now);
    if(!row)return null;
    const qualified=await ports.readRelease(row.release_receipt_sha256,signal);
    if(!qualified||qualified.role!==watchMomentRole)return null;
    const release=Object.freeze({...qualified.release});
    watchMomentProtectedApplePolicy(release);
    if(release.signed_build!==row.signed_build||release.apns_environment!==row.realm||
       release.protected_release_receipt_sha256!==row.release_receipt_sha256)return null;
    const scope:WatchDispatchScope=Object.freeze({installation:row.installation,receiver:row.receiver,
     incarnation:row.incarnation,epoch:row.epoch,key_fingerprint:row.key_fingerprint});
    const pair=Object.freeze({pair_binding:row.pair_binding,pair_generation:row.pair_generation,profile_binding:row.profile_binding});
    const pin=Object.freeze({scope,credentialId:p.credential_id,machineGeneration:p.machine_generation,deviceId:row.device_id,
     realm:row.realm,releaseReceiptSha256:row.release_receipt_sha256});
    if(!watchDispatchScopeBinding(pin.scope))return null;
    const fence=ports.captureOwnerFence(pin,pair);
    if(!fence)return null;
    current(fence);
    // Only the receiving actor has a synchronous view of its SQLite lease.
    // Do not export this callback via RPC or convert a D1 lookup into evidence.
    // OFF owner-snapshot reads use their independent exact read path below.
    let enrolledFence:(()=>void)|null=null;
    if(actorState&&intent.action!=="owner_snapshot"){
     const journal=await openSharedWatchAdmissionJournal(actorState,namespace,scope);
     enrolledFence=journal?.captureEnrolledOwner({...pin,corePair:pair})??null;
     if(!enrolledFence)return null;
    }
    const submitBeforeMs=Math.min(row.expires_ms,p.submit_before_ms,qualified.expiresAtMs);
    if(!Number.isSafeInteger(submitBeforeMs))return null;
    const assertCurrent=()=>{
     signal.throwIfAborted();
     const t=Date.now();
     if(t<now||t>=submitBeforeMs)throw Error("watch_authority_not_current");
     current(ports.assertEnabled);current(qualified.assertCurrent);current(fence);
     if(enrolledFence)current(enrolledFence);
    };
    assertCurrent();
    // Existing outer composition copies the verified claims before passing
    // them back. The closure is stable, private, and not a serialized value.
    snapshots.set(assertCurrent,{row,release:{...qualified,release}});
    return Object.freeze({...intent,installation:p.installation,credentialId:p.credential_id,
     machineGeneration:p.machine_generation,submitBeforeMs,assertCurrent});
   } catch {return null;}
 }
 const authority:SharedWatchEnrollmentAuthority={
  namespace,
  async verifyOutbound(opaque,intent,signal) {
   const proof=await verify(opaque,intent,signal);
   if(!proof||proof.action==="owner_snapshot")return null;
   return {...proof,action:proof.action};
  },
  async selectCurrent(verified:Readonly<VerifiedWatchInstallProof>,intent,signal) {
   const snapshot=snapshots.get(verified.assertCurrent);
   if(!snapshot||verified.action!==intent.action||verified.requestSha256!==intent.requestSha256)return null;
   try {
    const {row,release}=snapshot;
    const scope=Object.freeze({installation:row.installation,receiver:row.receiver,incarnation:row.incarnation,
     epoch:row.epoch,key_fingerprint:row.key_fingerprint});
    verified.assertCurrent();
    const facts=await readCurrentWatchMomentFacts(env.DB,scope,verified.credentialId,row.ha_user_hash,row.device_id,row.realm);
    if(!facts||facts.enabled!==1||facts.sealed!==0||!Number.isSafeInteger(facts.revision)||facts.revision<1||
       typeof facts.operation!=="string"||typeof facts.body_hash!=="string"||!digest.test(facts.token_hash))return null;
    const consent=await sha256Hex(canonical([facts.revision,facts.operation,facts.body_hash]));
    signal.throwIfAborted();verified.assertCurrent();
    const pinned=Object.freeze({credentialId:verified.credentialId,machineGeneration:verified.machineGeneration,scope,
     deviceId:row.device_id,realm:row.realm,releaseReceiptSha256:row.release_receipt_sha256});
    actorRelease={key:pinKey(pinned),release:release.release};
    return {pinned,admission:{...intent,scope,credentialId:pinned.credentialId,haUserHash:row.ha_user_hash,deviceId:row.device_id,
     corePair:{pair_binding:row.pair_binding,pair_generation:row.pair_generation,profile_binding:row.profile_binding},
     selection:{consent_generation:consent,registration_id:facts.id,apns_token_sha256:facts.token_hash,apns_environment:row.realm,
      protected_release_receipt_sha256:row.release_receipt_sha256},submitBeforeMs:verified.submitBeforeMs,assertCurrent:verified.assertCurrent}};
   } catch {return null;}
  },
  actorConfig(state,pin) {
   if(!actorRelease||actorRelease.key!==pinKey(pin))return null;
   const config=ports.actorConfig(state,pin,actorRelease.release);
   return config?.env.DB===env.DB&&canonical(config.release)===canonical(actorRelease.release)?config:null;
  },
 };
 async function resolveSnapshot(opaque:unknown,body:unknown,signal:AbortSignal) {
  if(typeof opaque!=="string"||opaque.length>4096)return null;
  const value=ownerSnapshotRequest(body);
  if(!value)return null;
  const verified=await verify(opaque,{
   audience:protectedWatchMomentDispatchAudience,role:watchMomentRole,action:"owner_snapshot",
   requestSha256:await sharedWatchOwnerRequestDigest(value),
  },signal);
  const snapshot=verified&&snapshots.get(verified.assertCurrent);
  if(!verified||!snapshot||snapshot.row.device_id!==value.device_id)return null;
  verified.assertCurrent();
  const r=snapshot.row;
  const scope=Object.freeze({installation:r.installation,receiver:r.receiver,incarnation:r.incarnation,epoch:r.epoch,key_fingerprint:r.key_fingerprint});
  const pin=Object.freeze({scope,credentialId:verified.credentialId,machineGeneration:verified.machineGeneration,deviceId:r.device_id,
   realm:r.realm,releaseReceiptSha256:r.release_receipt_sha256});
  return {verified,r,scope,pin,release:snapshot.release.release,value};
 }
 return Object.assign(authority,{
  /** Private local broker admission. This is not a recipient grant: edge RPC and
   * owning actor independently repeat the exact Watch proof and currentness. */
  async verifyBrokerEnvelope(envelope:WatchMachineEnvelope,signal:AbortSignal) {
   try {
    const {action,proof,wire}=envelope;
    const value=parseStrictJson(wire);
    const snapshot=action==="owner_snapshot"?await resolveSnapshot(proof,wire,signal):null;
    const verified=action==="owner_snapshot"?snapshot?.verified:await verify(proof,{
     audience:protectedWatchMomentDispatchAudience,role:watchMomentRole,action,
     requestSha256:await protectedWatchMomentActorRequestSha256(action,value),
    },signal);
    if(!verified)return null;
    if(verified.action!=="owner_snapshot"){
     const installProof={...verified,action:verified.action};
     const selected=await authority.selectCurrent(installProof,installProof,signal);
     if(!selected)return null;
     const {admission}=selected;
     if(verified.action==="publication_challenge"||verified.action==="publication_dispatch") {
      const event=decodeEvent(verified.action==="publication_dispatch"?(value as {event:unknown}).event:value);
      if(event.ha_install_id!==admission.scope.installation||event.ha_user_hash!==admission.haUserHash||
       event.device_id!==admission.deviceId)return null;
     }else if(verified.action==="native_status"){
      if(decodeWatchMomentNativeReceiptQuery(value).consent_generation!==admission.selection.consent_generation)return null;
     }
    }
    verified.assertCurrent();
    const scopeSha256=await sha256Hex(canonical(["DJC-WATCH-BROKER-SCOPE-V1",verified.installation,
     verified.credentialId,verified.machineGeneration]));
    const replaySha256=await sha256Hex(canonical(["DJC-WATCH-BROKER-REPLAY-V1",scopeSha256,verified.action,verified.requestSha256]));
    verified.assertCurrent();
    return Object.freeze({scopeSha256,replaySha256,expiresAtMs:verified.submitBeforeMs,assertCurrent:verified.assertCurrent});
   }catch{return null;}
  },
  async snapshotActorName(proof:unknown,body:unknown,signal:AbortSignal) {
   const selected=await resolveSnapshot(proof,body,signal);
   return selected&&{name:await watchRestoreActorName(selected.scope),assertCurrent:selected.verified.assertCurrent};
  },
  async signOwnerSnapshot(actor:DurableObjectState,opaque:unknown,body:unknown,signal:AbortSignal) {
   try {
    const s=await resolveSnapshot(opaque,body,signal);
    if(!s)return null;
    const name=await watchRestoreActorName(s.scope);
    if(!name||!actor.id.equals(namespace.idFromName(name)))return null;
    const config=ports.actorConfig(actor,s.pin,s.release);
    const signer=ports.ownerSnapshotSigner;
    if(!config||config.env.DB!==env.DB||canonical(config.release)!==canonical(s.release)||!signer)return null;
    const preKeyPin=config.preKey.pin, preKeyIssuer=preKeyPin.publicKeySha256;
    const preKey=Uint8Array.from(preKeyPin.publicKeySpki), ownerKey=Uint8Array.from(signer.publicKeySpki);
    if(!digest.test(preKeyIssuer)||!id.test(preKeyPin.generation)||preKeyPin.installation!==s.r.installation||
       preKeyPin.expiresAtMs<=Date.now()||preKey.length!==91||ownerKey.length!==91||
       await bytesSha256(preKey)!==preKeyIssuer)return null;
    const ownerKeyHash=await bytesSha256(ownerKey);
    if(ownerKeyHash===preKeyIssuer||ownerKeyHash===s.scope.key_fingerprint||
       ownerKeyHash===config.postKeyIssuer.publicKeySha256)return null;
    const ownerVerifyKey=await crypto.subtle.importKey("spki",ownerKey,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
    if(!actor.storage.sql.exec("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='watch_restore_authority'").toArray().length)return null;
    const restore=new WatchRestoreAuthority(actor.storage);
    const read=()=>readCurrentWatchMomentFacts(env.DB,s.scope,s.verified.credentialId,s.r.ha_user_hash,s.r.device_id,s.r.realm);
    const facts=await read();
    s.verified.assertCurrent();
    if(!facts||facts.sealed!==0||!digest.test(facts.token_hash)||
       (facts.revision===0&&(facts.enabled!==0||facts.operation!==null||facts.body_hash!==null))||
       (facts.revision!==0&&(!facts.operation||!facts.body_hash||!digest.test(facts.body_hash)))||
       restore.classifyObservation(s.scope,facts)!=="confirmed")return null;
    const accepted=facts.enabled===1?readWatchPreferenceAcceptance(actor.storage,s.scope,facts):null;
    if(facts.enabled===1&&!accepted)return null;
    const corePair={pair_binding:s.r.pair_binding,pair_generation:s.r.pair_generation,profile_binding:s.r.profile_binding};
    const selection={consent_generation:await sha256Hex(canonical([facts.revision,facts.operation,facts.body_hash])),
     registration_id:facts.id,apns_token_sha256:facts.token_hash,apns_environment:s.r.realm,
     protected_release_receipt_sha256:s.r.release_receipt_sha256};
    const hasLeaseJournal=actor.storage.sql.exec(`SELECT 1 FROM sqlite_schema WHERE type='table' AND name IN (
     'shared_watch_enrollment_lease_v1','shared_watch_enrollment_retirement_v1','shared_watch_enrollment_preference_off_v1'
    )`).toArray().length===3;
    const journal=accepted&&hasLeaseJournal?await openSharedWatchAdmissionJournal(actor,namespace,s.scope):null;
    const lease=journal?.guard({...s.pin,corePair,selection:{registration_id:selection.registration_id,
     apns_token_sha256:selection.apns_token_sha256,consent_generation:selection.consent_generation}},Date.now,true) ?? null;
    const guard=()=>{
     s.verified.assertCurrent();current(signer.assertCurrent);
     if(Date.now()>=preKeyPin.expiresAtMs)throw Error("watch_authority_not_current");
     lease?.();
    };
    guard();
    const receipt=lease?await readDurableWatchMomentRecipient(createWatchMomentProtectedReceiptReader({
     db:env.DB,actor,namespace,scope:s.scope,credentialId:s.verified.credentialId,haUserHash:s.r.ha_user_hash,deviceId:s.r.device_id,
     trust:{release:s.release,assertCurrent:guard},now:config.now,issuer:config.postKeyIssuer,expectedSelection:selection,
    }),signal):null;
    guard();
    const issued=Date.now();
    const payload=Object.freeze({version:1,client_nonce:s.value.client_nonce,installation:s.r.installation,
     credential_id:s.verified.credentialId,machine_generation:s.verified.machineGeneration,device_id:s.r.device_id,ha_user_hash:s.r.ha_user_hash,
     pair_binding:s.r.pair_binding,pair_generation:s.r.pair_generation,profile_binding:s.r.profile_binding,
     receiver:s.r.receiver,incarnation:s.r.incarnation,epoch:s.r.epoch,key_fingerprint:s.r.key_fingerprint,
     registration_id:facts.id,apns_token_sha256:facts.token_hash,apns_environment:s.r.realm,
     protected_release_receipt_sha256:s.r.release_receipt_sha256,watch_build:s.r.signed_build,pre_key_issuer_sha256:preKeyIssuer,
     pre_key_issuer_spki_b64:btoa(String.fromCharCode(...preKey)),pre_key_issuer_generation:preKeyPin.generation,
     first_key_sha256:receipt?.proof_binding_sha256??null,preference_accepted_at_ms:accepted?.accepted_at_ms??null,
     preference:Object.freeze({enabled:facts.enabled,revision:facts.revision,sealed:facts.sealed,
      operation:facts.operation,body_sha256:facts.body_hash}),
     issued_at_ms:issued,expires_at_ms:Math.min(issued+5000,s.verified.submitBeforeMs,preKeyPin.expiresAtMs,receipt?.expires_at_ms??Infinity),
    });
    const transcript=sharedWatchOwnerSnapshotSigningBytes(payload);
    const signature=Uint8Array.from(await signer.sign(transcript,signal));
    if(signature.length!==64||!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},ownerVerifyKey,signature,transcript))return null;
    guard();
    const latest=await read();
    guard();
    if(Date.now()>=payload.expires_at_ms||canonical(latest)!==canonical(facts)||
       restore.classifyObservation(s.scope,facts)!=="confirmed")return null;
    return {payload,signature_b64url:base64Url(signature.buffer)};
   } catch {return null;}
  },
 });
}

type Select=(env:ServingEnv)=>ReviewedWatchRuntime|null;

/** The production realm may only read the dedicated protected project
 * Watch release catalog. Sandbox retains its independent pre-existing port. */
export function withProjectWatchReleaseAuthority(
 runtime:ReviewedWatchRuntime,project: Pick<ReviewedWatchRuntime,"readRelease">,
):ReviewedWatchRuntime {
 return {...runtime,async readRelease(digest,signal) {
  const review=await project.readRelease(digest,signal);
  if(review?.release.apns_environment==="production")return review;
  const development=await runtime.readRelease(digest,signal);
  return development?.release.apns_environment==="sandbox"?development:null;
 }};
}
export function createSharedWatchMomentServing(select:Select=()=>null) {
 class WatchMomentRpc extends WorkerEntrypoint<ServingEnv> {
  private dispatch(kind:"enrollment"|"publication"|"snapshot",proof:unknown,action:unknown,body:unknown) {
   try {
    return select(this.env)?createRoutingOnlyWatchMomentRpc(this.env)(kind,proof,action,body):denied();
   }catch{return denied();}
  }
  watchEnrollment(proof:unknown,action:unknown,body:unknown) {
   return this.dispatch("enrollment",proof,action,body);
  }
  watchOwnerSnapshot(proof:unknown,body:unknown) {
   return this.dispatch("snapshot",proof,"owner_snapshot",body);
  }
  watchPublication(proof:unknown,action:unknown,body:unknown) {
   return this.dispatch("publication",proof,action,body);
  }
 }
 class WatchMomentDO extends DurableObject<ServingEnv> {
  override async fetch(){return closedHttp();}
  async watchEnrollment(proof:unknown,action:unknown,body:unknown) {
   try {
    const reviewed=select(this.env);
    return await runSharedWatchEnrollment(reviewed&&createD1WatchMomentAuthority(this.env,reviewed,this.ctx),this.env,this.ctx,proof,action,body);
   } catch{return denied();}
  }
  async watchOwnerSnapshot(proof:unknown,body:unknown) {
   try {
    const reviewed=select(this.env),authority=reviewed&&createD1WatchMomentAuthority(this.env,reviewed);
    const result=await authority?.signOwnerSnapshot(this.ctx,proof,body,AbortSignal.timeout(8_000));
    return result?Response.json(result,{headers}):denied();
   } catch{return denied();}
  }
  async watchPublication(proof:unknown,action:unknown,body:unknown) {
   try {
    const reviewed=select(this.env),authority=reviewed&&createD1WatchMomentAuthority(this.env,reviewed,this.ctx);
    return await createSharedWatchPublication(reviewed&&authority?{...reviewed,authority}:undefined)(this.ctx,proof,action,body);
   } catch{return denied();}
  }
 }
 return {WatchMomentRpc,WatchMomentDO};
}

/** Reviewed private composition only. The ingress binding for the returned
 * runtime and restricted issuer intake are distinct capabilities. */
export function createProjectWatchMomentServing(select:Select,issuer:Readonly<ProjectWatchReleaseIssuer>) {
 return createSharedWatchMomentServing(env=>{
  const runtime=select(env);
  return runtime&&withProjectWatchReleaseAuthority(runtime,createProjectWatchReleaseAuthority(env.DB,issuer));
 });
}

const closed=createSharedWatchMomentServing();
export class SharedWatchMomentRpc extends closed.WatchMomentRpc {}
export class SharedWatchMomentActor extends closed.WatchMomentDO {}
export default {fetch:closedHttp};

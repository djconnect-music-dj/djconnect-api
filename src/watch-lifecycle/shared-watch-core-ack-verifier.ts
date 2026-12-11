/** Private, unmounted ES256 verifier. The reviewed operator/restore machinery
 * must install the independent actor-local Core pair anchor; neither an ACK,
 * D1 nor this module can create/restore it. Missing table is a denial. */
import {sha256Hex} from "../crypto";
import {canonical,parseStrictJson} from "../surface-push/wire";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import type {VerifiedWatchAckHostWitness,WatchAckClaimPorts} from "./shared-watch-ordinary-ack-claim";

const id=/^[A-Za-z0-9._~-]{1,160}$/;
const digest=/^[a-f0-9]{64}$/;
const domain="DJC-WATCH-CORE-ORDINARY-ACK-WITNESS-V1";
const encoder=new TextEncoder();
const exact=(v:unknown,keys:readonly string[]):v is Record<string,unknown>=>
 v!==null&&typeof v==="object"&&!Array.isArray(v)&&
 Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const has=(v:unknown,re:RegExp):v is string=>typeof v==="string"&&re.test(v);
const positive=(v:unknown):v is number=>typeof v==="number"&&Number.isSafeInteger(v)&&v>0;
const scopeKeys=["installation","receiver","incarnation","epoch","key_fingerprint"];
const pairKeys=["pair_binding","pair_generation","profile_binding"];
type Pair=VerifiedWatchAckHostWitness["corePair"];

function decode(value:unknown,length:number) {
 if(!has(value,/^[A-Za-z0-9_-]+$/)||value.length!==Math.ceil(length*8/6))return null;
 const raw=atob(value.replaceAll("-","+").replaceAll("_","/"));
 if(raw.length!==length||btoa(raw).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")!==value)return null;
 return Uint8Array.from(raw,c=>c.charCodeAt(0));
}

/** Read-only contract for independently provisioned SQLite state. One state
 * per stable receiver actor, with non-reusable revision and monotonic operator
 * withdrawal. Operators must not edit approved coordinates in place or
 * reactivate an old revision. This module has no writer/fallback. */
export const watchCoreAckAnchorSchema=`CREATE TABLE watch_core_ack_anchor_v1 (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL CHECK(revision>0),
 state TEXT NOT NULL CHECK(state IN ('active','withdrawn')), binding TEXT NOT NULL
)`;

export function createWatchIndependentCoreAckVerifier(
 ports:Pick<WatchAckClaimPorts,"actor"|"namespace">,
 pinned:Readonly<{kid:string;publicKey:{kty:"EC";crv:"P-256";x:string;y:string};fingerprintSha256:string}>,
):WatchAckClaimPorts["verifyHostWitness"] {
 const kid=pinned.kid,fingerprint=pinned.fingerprintSha256;
 const {kty,crv,x,y}=pinned.publicKey;
 const jwk={kty,crv,x,y};
 return async(opaque,intent,signal)=>{
  try{
   const observed=Date.now();
   signal.throwIfAborted();
   if(!has(kid,id)||!has(fingerprint,digest)||kty!=="EC"||crv!=="P-256"||!decode(x,32)||!decode(y,32)||
    !exact(opaque,["kid","body","signature"])||opaque.kid!==kid||typeof opaque.body!=="string"||opaque.body.length>4096)return null;
   const signature=decode(opaque.signature,64),body=opaque.body;
   if(!signature)return null;
   const v=parseStrictJson(body);
   if(!exact(v,["v","operation","receipt","receipt_sha256","nonce_sha256","scope","owner_hash","device","credential",
    "machine_generation","core_pair","issued_ms","submit_before_ms"])||canonical(v)!==body||v.v!==1||
    !has(v.operation,id)||v.operation!==intent.operation||!has(v.receipt,id)||v.receipt!==intent.receipt||
    !has(v.receipt_sha256,digest)||!has(v.nonce_sha256,digest)||!has(v.owner_hash,digest)||
    !has(v.device,/^djconnect-watchos-[A-Za-z0-9]{12}$/)||!has(v.credential,id)||!positive(v.machine_generation)||
    !positive(v.issued_ms)||!positive(v.submit_before_ms)||v.issued_ms>observed||v.submit_before_ms<=observed||
    v.submit_before_ms-v.issued_ms>30_000||!exact(v.scope,scopeKeys)||
    !exact(v.core_pair,pairKeys)||!has(v.core_pair.pair_binding,digest)||
    !has(v.core_pair.pair_generation,/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)||
    !has(v.core_pair.profile_binding,/^[a-f0-9]{32}$/))return null;
   const scope=Object.freeze(v.scope as unknown as WatchDispatchScope),corePair=Object.freeze(v.core_pair as Pair);
   const expires=v.submit_before_ms;
   const actorName=await watchRestoreActorName(scope);
   if(!actorName||!ports.actor.id.equals(ports.namespace.idFromName(actorName))||
    await sha256Hex(canonical(jwk))!==fingerprint)return null;
   const binding=canonical(["DJC-WATCH-CORE-ORDINARY-ACK-ANCHOR-V1",kid,fingerprint,scope,v.owner_hash,v.device,
    v.credential,v.machine_generation,corePair]);
   const initial=ports.actor.storage.sql.exec<{revision:number}>(`SELECT revision FROM watch_core_ack_anchor_v1
    WHERE singleton=1 AND state='active' AND binding=?`,binding).toArray()[0]?.revision;
   if(!positive(initial))return null;
   const assertCurrent=()=>{
    signal.throwIfAborted();
    const now=Date.now();
    if(now<observed||now>=expires||ports.actor.storage.sql.exec(`SELECT revision FROM watch_core_ack_anchor_v1
     WHERE singleton=1 AND state='active' AND binding=? AND revision=?`,binding,initial).toArray().length!==1)
     throw Error("watch_pending_core_not_current");
   };
   const key=await crypto.subtle.importKey("jwk",jwk,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
   if(!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,encoder.encode(canonical([domain,kid,body]))))return null;
   assertCurrent();
   return Object.freeze({operation:v.operation,receipt:v.receipt,receiptSha256:v.receipt_sha256,nonceSha256:v.nonce_sha256,
    scope,ownerHash:v.owner_hash,deviceId:v.device,credentialId:v.credential,machineGeneration:v.machine_generation,
    issuedMs:v.issued_ms,
    corePair,submitBeforeMs:expires,assertCurrent});
  }catch{return null;}
 };
}

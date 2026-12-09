import type {Fetcher} from "../apns";
import {notificationText,SUPPORTED_LANGUAGES} from "../messages";
import {sanitizeAnnouncementHint} from "../validation";
import {sha256Hex} from "../crypto";
import {canonical,parseStrictJson} from "../surface-push/wire";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {openSharedWatchProviderOrder} from "./shared-watch-provider-order";

const audience="djconnect-native-watch-ask-dj-egress-v1";
const role="watch_ask_dj_alert";
const digest=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9._~-]{1,160}$/;
const absent=()=>Error("watch_ask_dj_egress_unavailable");
const limit=4096;

type ProtectedWatchAskDJGrant={
 version:1;audience:typeof audience;role:typeof role;scope:WatchDispatchScope;
 credential:string;machineGeneration:number;pairBinding:string;pairGeneration:string;
 owner:string;device:string;registration:string;tokenSha256:string;nonceSha256:string;
 realm:"sandbox"|"production";operation:string;payloadSha256:string;expiresMs:number;
};
interface WatchAskDJOwner {
 actor:DurableObjectState;namespace:Pick<DurableObjectNamespace,"idFromName">;db:D1Database;
 /** Distinct private Ask role signing authority, never the Watch Moments signer. */
 issuer:CryptoKey;
 /** Pinned existing Watch Moments and lifecycle signer fingerprints must differ. */
 excludedIssuerFingerprints:readonly string[];
 /** Path-private and separately verified exact current scope, credential and realm.
  * Must be synchronous in the stable actor and prove exclusive cutover. */
 capture(grant:Readonly<ProtectedWatchAskDJGrant>):(()=>void)|null;
 /** The isolated provider adds its own authorization, never from the caller. */
 provider:Fetcher;
}
export const watchAskDJEgressSigningBytes=(grant:unknown)=>
 Uint8Array.from(new TextEncoder().encode(canonical(["DJC-WATCH-ASK-DJ-EGRESS-V1",grant])));

function strict(wire:string,now:number) {
 const g=parseStrictJson(wire) as ProtectedWatchAskDJGrant;
 const fields=["version","audience","role","scope","credential","machineGeneration","pairBinding","pairGeneration",
  "owner","device","registration","tokenSha256","nonceSha256","realm","operation","payloadSha256","expiresMs"];
 if(!g||Object.keys(g).length!==fields.length||!fields.every(f=>Object.hasOwn(g,f))||canonical(g)!==wire||
  g.version!==1||g.audience!==audience||g.role!==role||!g.scope||Object.keys(g.scope).length!==5||!watchDispatchScopeBinding(g.scope)||
  ![g.credential,g.registration,g.operation].every(x=>typeof x==="string"&&id.test(x))||
  ![g.owner,g.tokenSha256,g.nonceSha256,g.pairBinding,g.payloadSha256].every(x=>typeof x==="string"&&digest.test(x))||
  typeof g.device!=="string"||!/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(g.device)||
  typeof g.pairGeneration!=="string"||!(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/).test(g.pairGeneration)||
  (g.realm!=="sandbox"&&g.realm!=="production")||!Number.isSafeInteger(g.machineGeneration)||g.machineGeneration<1||
  !Number.isSafeInteger(g.expiresMs)||g.expiresMs<=now||g.expiresMs-now>10_000)throw absent();
 return Object.freeze({...g,scope:Object.freeze(g.scope)});
}

function exactAskPayload(wire:string,now:number) {
 const p=parseStrictJson(wire) as {event_type?:string;open_target?:string;private_reply_expires_at?:number;
  client_message_id?:string;history_revision?:string;announcement?:unknown;aps?:{"thread-id"?:string;alert?:unknown;sound?:string;"interruption-level"?:string}};
 if(!p||!p.aps||typeof p.aps.alert!=="object"||p.aps["thread-id"]!=="ask-dj"||
  (p.event_type!=="ask_dj_response"&&p.event_type!=="ask_dj_confirm")||
  (p.open_target!=="ask_dj"&&p.open_target!=="ask_dj_private")||
  !Object.keys(p).every(k=>["aps","event_type","history_revision","client_message_id","private_reply_expires_at","open_target","announcement"].includes(k)))throw absent();
 const eventType=p.event_type;
 if(p.aps.sound!=="default"||p.aps["interruption-level"]!=="active"||
  Object.keys(p.aps).length!==4||!SUPPORTED_LANGUAGES.some(language=>canonical(notificationText(eventType,language))===canonical(p.aps!.alert))||
  (p.history_revision!==undefined&&(typeof p.history_revision!=="string"||!/^\d{1,20}$/.test(p.history_revision)))||
  (p.announcement!==undefined&&canonical(sanitizeAnnouncementHint(p.announcement)??null)!==canonical(p.announcement)))throw absent();
 if(p.open_target==="ask_dj_private"){
  if(p.event_type!=="ask_dj_response"||typeof p.client_message_id!=="string"||
   !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(p.client_message_id)||
   !Number.isSafeInteger(p.private_reply_expires_at)||p.private_reply_expires_at!*1000<=now||
   p.history_revision!==undefined||p.announcement!==undefined)throw absent();
 }else if(p.private_reply_expires_at!==undefined)throw absent();
 return p;
}

/** Separate Ask role provider adapter. Not a route, grant issuer or generic
 * bearer resolver. No provider, scope or native credential is inferred. */
export function createSharedWatchAskDJEgress(owner?:WatchAskDJOwner) {
 return async(wire:string,signature:Uint8Array<ArrayBuffer>,input:RequestInfo|URL,init:RequestInit):Promise<Response>=>{
  if(!owner||typeof wire!=="string"||wire.length<1||wire.length>2048||signature.length!==64||
    typeof init?.body!=="string"||new TextEncoder().encode(init.body).byteLength>4096||!init.signal)throw absent();
  const started=Date.now(),g=strict(wire,started),sig=Uint8Array.from(signature),headers=new Headers(init.headers);
  const immutable={...init,headers,body:init.body};
  const payload=exactAskPayload(init.body,started);
  headers.delete("authorization");
  if(payload.private_reply_expires_at!==undefined)headers.set("apns-expiration",String(payload.private_reply_expires_at));
  if(await sha256Hex(init.body)!==g.payloadSha256||owner.issuer.type!=="public"||owner.issuer.algorithm.name!=="ECDSA"||
   (owner.issuer.algorithm as {namedCurve?:string}).namedCurve!=="P-256"||
   !await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},owner.issuer,sig,watchAskDJEgressSigningBytes(g)))throw absent();
  const spki=await crypto.subtle.exportKey("spki",owner.issuer);
  if(!(spki instanceof ArrayBuffer))throw absent();

  const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",spki)),v=>v.toString(16).padStart(2,"0")).join("");
  if(fingerprint===g.scope.key_fingerprint||owner.excludedIssuerFingerprints.length<1||
   !owner.excludedIssuerFingerprints.every(f=>digest.test(f))||owner.excludedIssuerFingerprints.includes(fingerprint))throw absent();
  const scope=watchDispatchScopeBinding(g.scope);
  const name=await watchRestoreActorName(g.scope);
  if(!scope||!name||!owner.actor.id.equals(owner.namespace.idFromName(name)))throw absent();
  const authority=owner.capture(g);
  if(!authority)throw absent();
  const current=()=>{
   init.signal!.throwIfAborted();
   const now=Date.now();
   if(now<started||now>=g.expiresMs||(payload.private_reply_expires_at!==undefined&&now>=payload.private_reply_expires_at*1000))throw absent();
   const r:unknown=authority();
   if(r!==undefined){if(r instanceof Promise)void r.catch(()=>{});throw absent();}
  };
  current();
  const row=await owner.db.prepare(`SELECT p.nonce AS nonce FROM protected_watch_registrations p JOIN registrations r ON r.id=p.registration
   AND r.apns_token_nonce=p.nonce AND r.apns_token_hash=p.token_hash AND r.ha_install_id=p.installation AND r.device_id=p.device
   JOIN install_tokens t ON t.id=? AND t.ha_install_id=r.ha_install_id AND t.disabled=0
   WHERE p.scope=? AND p.installation=? AND p.device=? AND p.registration=? AND p.token_hash=? AND p.pending_invalidation=0
   AND r.client_type='watchos' AND r.ha_user_hash=? AND r.apns_environment=? AND r.topic='dev.djconnect.ios.watch'
   AND r.app_bundle_id=r.topic AND r.invalid=0 AND r.disabled=0
   AND EXISTS(SELECT 1 FROM json_each(CASE WHEN json_valid(r.categories_json) THEN r.categories_json ELSE '[]' END) WHERE value='ask_dj')
   AND (?=0 OR EXISTS(SELECT 1 FROM json_each(CASE WHEN json_valid(r.categories_json) THEN r.categories_json ELSE '[]' END)
     WHERE value='ask_dj_private_reply_v1'))`)
   .bind(g.credential,scope,g.scope.installation,g.device,g.registration,g.tokenSha256,g.owner,g.realm,Number(payload.open_target==="ask_dj_private"))
   .first<{nonce:string}>();
  if(!row||await sha256Hex(row.nonce)!==g.nonceSha256)throw absent();
  current();
  const order=await openSharedWatchProviderOrder(owner.actor,owner.namespace,{scope:g.scope,registration:g.registration,tokenSha256:g.tokenSha256,nonceSha256:g.nonceSha256,realm:g.realm});
  if(!order)throw absent();
  order.assertUnblocked();
  const sql=owner.actor.storage.sql;
  sql.exec("CREATE TABLE IF NOT EXISTS shared_watch_ask_dj_one_use_v1(operation TEXT PRIMARY KEY NOT NULL, expires_ms INTEGER NOT NULL)");
  sql.exec("CREATE TABLE IF NOT EXISTS shared_watch_ask_dj_clock_v1(slot INTEGER PRIMARY KEY CHECK(slot=1), floor_ms INTEGER NOT NULL)");
  const claimed=owner.actor.storage.transactionSync(()=>{
   current();
   const now=Date.now();
   if(!sql.exec(`INSERT INTO shared_watch_ask_dj_clock_v1 VALUES (1,?)
      ON CONFLICT(slot) DO UPDATE SET floor_ms=excluded.floor_ms WHERE excluded.floor_ms>=floor_ms RETURNING floor_ms`,now).toArray().length)return false;
   sql.exec("DELETE FROM shared_watch_ask_dj_one_use_v1 WHERE expires_ms<=?",now);
   return sql.exec(`INSERT OR IGNORE INTO shared_watch_ask_dj_one_use_v1 SELECT ?,?
    WHERE (SELECT count(*) FROM shared_watch_ask_dj_one_use_v1)<? RETURNING operation`,
    g.operation,g.expiresMs,limit).toArray().length===1;
  });
  if(!claimed)throw absent();
  await owner.actor.storage.sync();
  return order.wrap(owner.provider,current)(input,immutable);
 };
}

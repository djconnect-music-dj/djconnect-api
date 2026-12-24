// Closed named-owner composition candidate. Deliberately absent from public Worker routing.
import {base64Url,sha256Hex} from "../crypto";
import {bytes,closed,hex} from "../surface-push/issuer-wire";
import type {AppEnv} from "../types";
import type {Fetcher} from "../apns";
import {apnsProviderCredentials} from "../apns";
import {momentProducerTranscript} from "../watch-moment/producer-proof";
import {momentAlertTopics} from "../watch-moment/service";
import {canonical,decodeEvent,need,VERSION,type MomentEvent} from "../watch-moment/wire";
import type {Limits,MomentRegistration} from "../watch-moment/store";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {createOwnedWatchMoment} from "./owned-moment";
import {isWatchMomentProtectedReceiptReader,readDurableWatchMomentRecipient,type WatchMomentNativeReceiptOwner,type WatchMomentProtectedReceiptReader} from "./moment-native-receipt-owner";
import {readWatchPreferenceState} from "./registry-scope";
import {WatchRestoreAuthority} from "./restore-authority";

export const watchMomentPublicationAudience="djconnect-watch-moment-publication-v1";
export const watchMomentOwnerProtocol=Object.freeze({role:"watch_moment_alert",version:VERSION,audience:watchMomentPublicationAudience});
const topic=momentAlertTopics.watchos;
const closedLane="watch_moment_owner_unavailable";
const maxOutstanding=128;
const ownerLimits:Limits={capacity:4096,installationCapacity:512,recipientBurst:10};
interface WatchMomentOwner<Reader> {
 env:AppEnv;
 actor:DurableObjectState;
 namespace:DurableObjectNamespace;
 scope:Readonly<WatchDispatchScope>;
 nativeReceipts:Reader;
 assertAuthorityCurrent():void;
 now():number;
}
type StoredChallenge = {challenge:string;event_sha256:string;recipient_binding:string;deadline_ms:number};

function clock(value:number) {need(Number.isSafeInteger(value)&&value>0,closedLane,503);return value;}
function watchOwnerSpki(value:string) {
 need(/^[a-f0-9]{182}$/.test(value),closedLane,403);
 return Uint8Array.from(value.match(/../g)!,pair=>Number.parseInt(pair,16));
}

/** The pre-existing WatchPrivatePreference route still owns user intent;
 * this stable owner reads confirmed intent and adds a separate Core challenge.
 * No install bearer, caller flag, token, or Widget receipt can create authority. */
export function createOwnedWatchMomentChannel(owner?:WatchMomentOwner<WatchMomentProtectedReceiptReader>,fetcher:Fetcher=fetch) {
 return ownedWatchMomentChannel(owner&&isWatchMomentProtectedReceiptReader(owner.nativeReceipts)?owner:undefined,fetcher);
}

/** Offline legacy composition fixture, not an accepted named production path. */
export function createLegacyWatchMomentChannelForQualification(owner?:WatchMomentOwner<WatchMomentNativeReceiptOwner>,fetcher:Fetcher=fetch) {
 return ownedWatchMomentChannel(owner,fetcher);
}
function ownedWatchMomentChannel(owner:WatchMomentOwner<WatchMomentNativeReceiptOwner|WatchMomentProtectedReceiptReader>|undefined,fetcher:Fetcher) {
 const reject=async()=>{need(false,closedLane,503);};
 if(!owner)return Object.freeze({challenge:reject,dispatch:reject});
 const authority=Object.freeze({...owner,scope:Object.freeze({...owner.scope})});
 const {env,actor,namespace,scope,now}=authority;
 function current(signal:AbortSignal) {
  need(signal instanceof AbortSignal&&!signal.aborted,closedLane,403);
  const live:unknown=authority.assertAuthorityCurrent();
  if(live instanceof Promise)void live.catch(()=>{});
  need(live===undefined,closedLane,403);
  return clock(now());
 }
 async function recipient(event:Readonly<MomentEvent>,signal:AbortSignal) {
  current(signal);
  const native=await readDurableWatchMomentRecipient(authority.nativeReceipts,signal);
  need(native&&watchDispatchScopeBinding(scope)!==null&&watchDispatchScopeBinding(scope)===watchDispatchScopeBinding(native.original)&&
   event.ha_install_id===scope.installation&&event.device_id===native.original.device_id&&event.ha_user_hash===native.original.ha_user_hash,
   closedLane,403);
  const actorName=await watchRestoreActorName(scope);
  need(actorName&&actor.id.equals(namespace.idFromName(actorName))&&apnsProviderCredentials(env,native.original.apns_environment),closedLane,403);
  const preference=await readWatchPreferenceState(env.DB,scope);
  need(preference?.enabled===1&&preference.sealed===0&&preference.revision===native.grant.consent_revision&&
   preference.operation===native.grant.consent_operation&&preference.body_hash===native.grant.consent_body_sha256&&
   new WatchRestoreAuthority(actor.storage).classifyObservation(scope,preference)==="confirmed"&&
   event.created_at_ms>=native.grant.consent_committed_at_ms,closedLane,403);
  const rows=await env.DB.prepare(`SELECT * FROM registrations WHERE ha_install_id=? AND ha_user_hash=? AND device_id=?
   AND client_type='watchos' AND apns_environment=? AND topic=? AND app_bundle_id=? AND disabled=0 AND invalid=0 LIMIT 2`)
   .bind(scope.installation,event.ha_user_hash,event.device_id,native.original.apns_environment,topic,topic).all<MomentRegistration>();
  const registration=rows.results[0];
  need(rows.results.length===1&&registration.id===native.original.registration_id&&
   registration.apns_token_hash===native.original.apns_token_sha256,closedLane,403);
  const registeredCore=await env.DB.prepare(`SELECT public_spki_hex FROM watch_lifecycle_issuer WHERE
   installation=? AND epoch=? AND key_fingerprint=? AND scope='watch-lifecycle' AND active=1`)
   .bind(scope.installation,scope.epoch,scope.key_fingerprint).first<{public_spki_hex:string|null}>();
  need(registeredCore?.public_spki_hex,closedLane,403);
  const keyBytes=watchOwnerSpki(registeredCore.public_spki_hex);
  need(Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",keyBytes)),byte=>byte.toString(16).padStart(2,"0")).join("")===scope.key_fingerprint,closedLane,403);
  const recipient_binding=await sha256Hex(watchDispatchScopeBinding(scope)!);
  const registration_binding=await sha256Hex(canonical([registration.id,registration.apns_token_hash,registration.apns_environment,
   scope.epoch,scope.incarnation,native.original.protected_release_receipt_sha256,native.grant.consent_revision,
   native.grant.consent_body_sha256,native.grant.consent_committed_at_ms,native.proof_binding_sha256]));
  const expires_at_ms=Math.min(event.expires_at_ms,native.expires_at_ms);
  need(current(signal)<expires_at_ms,closedLane,403);
  return {recipient_binding,registration_binding,registration,keyBytes,expires_at_ms,eligible_since_ms:native.grant.consent_committed_at_ms};
 }
 function storage() {
  const sql=actor.storage.sql;
  sql.exec(`CREATE TABLE IF NOT EXISTS watch_moment_alert_challenge_v1 (
   challenge TEXT PRIMARY KEY NOT NULL,event_sha256 TEXT NOT NULL,recipient_binding TEXT NOT NULL,deadline_ms INTEGER NOT NULL)`);
  return sql;
 }
 return Object.freeze({
  async challenge(value:unknown,signal:AbortSignal) {
   const event=decodeEvent(value),admitted=await recipient(event,signal),event_sha256=await sha256Hex(canonical(event));
   const at=current(signal),deadline_ms=Math.min(admitted.expires_at_ms,at+5_000),challenge=base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
   need(deadline_ms>at,closedLane,403);
   const sql=storage();
   const reserved=actor.storage.transactionSync(()=>{
    sql.exec("DELETE FROM watch_moment_alert_challenge_v1 WHERE deadline_ms<=?",current(signal));
    return sql.exec(`INSERT OR IGNORE INTO watch_moment_alert_challenge_v1 SELECT ?,?,?,?
     WHERE (SELECT count(*) FROM watch_moment_alert_challenge_v1)<? RETURNING challenge`,
     challenge,event_sha256,admitted.registration_binding,deadline_ms,maxOutstanding).toArray().length===1;
   });
   need(reserved,closedLane,409);
   return {version:VERSION,audience:watchMomentPublicationAudience,challenge,deadline_ms,event_sha256};
  },
  async dispatch(value:unknown,signal:AbortSignal) {
   closed(value,["event","challenge","signature"]);
   const event=decodeEvent(value.event);
   need(typeof value.challenge==="string"&&typeof value.signature==="string",closedLane,403);
   bytes(value.challenge,32); const signature=Uint8Array.from(bytes(value.signature,64));
   const challenge=value.challenge;
   const admitted=await recipient(event,signal),event_sha256=await sha256Hex(canonical(event));
   hex(event_sha256);
   const sql=storage();
   const row=sql.exec<StoredChallenge>(`SELECT challenge,event_sha256,recipient_binding,deadline_ms FROM watch_moment_alert_challenge_v1
    WHERE challenge=? AND event_sha256=? AND recipient_binding=? AND deadline_ms>?`,
    challenge,event_sha256,admitted.registration_binding,current(signal)).toArray()[0];
   need(row&&row.deadline_ms<=admitted.expires_at_ms,closedLane,403);
   const core=await crypto.subtle.importKey("spki",admitted.keyBytes,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
   need(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},core,signature,
    momentProducerTranscript(watchMomentPublicationAudience,event_sha256,challenge,"send",row.deadline_ms)),closedLane,403);
   const permit=()=>need(current(signal)<row.deadline_ms,closedLane,403);
   permit();
   const consumed=actor.storage.transactionSync(()=>sql.exec(`DELETE FROM watch_moment_alert_challenge_v1
    WHERE challenge=? AND event_sha256=? AND recipient_binding=? AND deadline_ms=? AND deadline_ms>? RETURNING challenge`,
    challenge,event_sha256,admitted.registration_binding,row.deadline_ms,current(signal)).toArray().length===1);
   need(consumed,closedLane,403);
   // The challenge fences this invocation through provider entry. The
   // original event and native receipt separately bound APNs retention.
   const work=AbortSignal.any([signal,AbortSignal.timeout(Math.max(1,row.deadline_ms-current(signal)))]);
   const service=createOwnedWatchMoment({env,actor,namespace,scope,now,limits:ownerLimits,assertCurrent:permit,
    async admit(original,action,checkSignal){
     need(action==="send"&&canonical(original)===canonical(event),closedLane,403);permit();
     const latest=await recipient(event,checkSignal);
     need(latest.registration_binding===admitted.registration_binding&&latest.recipient_binding===admitted.recipient_binding,
      closedLane,403);
     return {...latest,event_hash:event_sha256};
    }},(input,init)=>{permit();return fetcher(input,init);});
   try {
    const result=await service.dispatch(event,work);
    return {version:VERSION,event_id:result.event_id,state:result.state,provider_status:result.provider_status,
     transport_expires_at_ms:result.expires_at_ms,retry_at_ms:result.retry_at_ms};
   } finally {service.close();}
  },
 });
}

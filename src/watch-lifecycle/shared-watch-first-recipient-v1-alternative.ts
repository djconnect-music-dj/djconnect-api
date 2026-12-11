/** Unmounted V1 alternative. Can reserve a challenge and adopt one verified
 * key, but has no recipient, delivery, lease, or public route port. */
import {base64Url,sha256Hex} from "../crypto";
import {canonical,need,parseStrictJson} from "../surface-push/wire";
import {authenticateInstallation} from "../native-push/installation-publisher";
import {consumeFirstKeyApple,createWidgetFirstKeyAppleVerifier} from "../native-push/first-key-apple";
import {watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {readWatchPreferenceAcceptance} from "./preference-acceptance";
import {decodeWatchMomentNativeProof} from "./moment-native-receipt-owner";
import {watchMomentFirstKeyAudience,watchMomentFirstKeySigningBytes,watchMomentProtectedApplePolicy,
 type ProtectedWatchMomentRelease,type WatchMomentNativeChallenge} from "./moment-recipient-admission";
import {matchesOrdinaryWatchPendingAnchor} from "./shared-watch-ordinary-pending-anchor";
import type {WatchPreferenceState} from "./restore-authority";

interface Pending {
 readonly scope:WatchDispatchScope;
 readonly credentialId:string;
 readonly machineGeneration:number;
 readonly haUserHash:string;
 readonly deviceId:string;
 readonly registrationId:string;
 readonly apnsTokenSha256:string;
 readonly corePair:Readonly<{pair_binding:string;pair_generation:string;profile_binding:string}>;
 readonly preference:WatchPreferenceState;
 readonly release:Readonly<ProtectedWatchMomentRelease>;
 readonly expiresAtMs:number;
 readonly ordinaryAnchor:Parameters<typeof matchesOrdinaryWatchPendingAnchor>[0];
 readonly ordinaryHost:Parameters<typeof matchesOrdinaryWatchPendingAnchor>[1];
 assertCurrent():void;
}
interface Ports {
 readonly actor:DurableObjectState;
 readonly namespace:Pick<DurableObjectNamespace,"idFromName">;
 readonly db:D1Database;
 /** Independently authenticated, decision-bound status ticket. This is not
  * the current ACK resolver and must not require the old ordinary row. */
 resolveRetainedStatus?(opaque:string,operationId:string,signal:AbortSignal):Promise<Readonly<{
  coordinateHash:string;issuedMs:number;expiresMs:number;assertCurrent():void;
 }> | null>;

 /** Independent pending-token/ID + HA witness. The same canonical machine
  * intent must be authenticated independently at both stages. A legacy
  * active recipient, caller body, or actual bearer alone is insufficient. */
 resolvePending(opaque:string, intent:Readonly<{action:"challenge"|"register"|"readback";requestSha256:string}>,
  signal:AbortSignal):Promise<Pending|null>;
}
type Row={status_ms:number|null;generation:number; owner_hash:string;coordinate:string;original:string;operation_id:string;expires_ms:number;key_sha256:string|null;transcript_sha256:string|null};
const id=/^[A-Za-z0-9._~-]{1,160}$/;
const hex=/^[a-f0-9]{64}$/;
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const watchPendingV1RequestSha256=(action:"challenge"|"register"|"readback",request:unknown)=>sha256Hex(canonical([
 "DJC-WATCH-PENDING-RECIPIENT-V1-AUTHORITY",action,request,
]));
function sync(fn:()=>void){
 const result:unknown=fn();
 if(result instanceof Promise)void result.catch(()=>{});
 need(result===undefined);
}

export function createSharedWatchFirstRecipientV1Alternative(ports?:Readonly<Ports>){
 if(!ports)return null;
 const {actor,namespace,db}=ports,resolve=ports.resolvePending.bind(ports);
 async function perform(request:Request,opaque:string,action:"challenge"|"register"|"readback",wire:string){
  let committedOperation:string|undefined;
  try{
   need(request.method==="POST"&&!request.headers.has("origin")&&!request.headers.has("cookie")
    &&!request.signal.aborted&&typeof opaque==="string"&&/^[A-Za-z0-9._~-]{1,8192}$/.test(opaque)
    &&typeof wire==="string"&&wire.length<=16_384);
   const body=parseStrictJson(wire);
   need(canonical(body)===wire);
   let proof:ReturnType<typeof decodeWatchMomentNativeProof>|null=null;
   if(action==="challenge")need(body===null); // Existing Relay broker-native challenge body.
   else if(action==="register")proof=decodeWatchMomentNativeProof(body);
   else need(typeof body==="string"&&uuid.test(body));
   const signal=AbortSignal.any([request.signal,AbortSignal.timeout(8_000)]);
   const began=Date.now();
   const credential=await authenticateInstallation(request,db,()=>!signal.aborted);
   const raw=await resolve(opaque,Object.freeze({action,requestSha256:await watchPendingV1RequestSha256(action,body)}),signal);
   need(raw&&typeof raw.assertCurrent==="function");
   const admitted=Object.freeze({...raw,scope:Object.freeze({...raw.scope}),corePair:Object.freeze({...raw.corePair}),
    preference:Object.freeze({...raw.preference}),release:Object.freeze({...raw.release}),assertCurrent:raw.assertCurrent.bind(raw)});
   need(admitted.credentialId===credential.id&&admitted.scope.installation===credential.ha_install_id
    &&Number.isSafeInteger(admitted.machineGeneration)&&admitted.machineGeneration>0
    &&Number.isSafeInteger(admitted.expiresAtMs)&&admitted.expiresAtMs>began
    &&id.test(admitted.registrationId)&&hex.test(admitted.haUserHash)&&hex.test(admitted.apnsTokenSha256)
    &&/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(admitted.deviceId)&&hex.test(admitted.corePair?.pair_binding)
    &&uuid.test(admitted.corePair?.pair_generation)&&/^[a-f0-9]{32}$/.test(admitted.corePair?.profile_binding));
   const anchor=raw.ordinaryAnchor&&Object.freeze({...raw.ordinaryAnchor});
   const host=raw.ordinaryHost&&Object.freeze({...raw.ordinaryHost});
   need(host&&matchesOrdinaryWatchPendingAnchor(anchor,host,
    {id:credential.id,installationId:credential.ha_install_id},admitted.release.bundle_id)
    &&host.userHash===admitted.haUserHash&&host.deviceId===admitted.deviceId&&host.tokenHash===admitted.apnsTokenSha256
    &&host.registrationId===admitted.registrationId&&host.machineGeneration===admitted.machineGeneration
    &&host.pairBinding===admitted.corePair.pair_binding&&host.pairGeneration===admitted.corePair.pair_generation
    &&host.profileBinding===admitted.corePair.profile_binding);
   const {installation,receiver,incarnation,epoch,key_fingerprint}=admitted.scope;
   const scope=Object.freeze({installation,receiver,incarnation,epoch,key_fingerprint});
   const release=Object.freeze({...admitted.release});
   const preference=Object.freeze({...admitted.preference});
   const name=await watchRestoreActorName(scope);
   need(name&&actor.id.equals(namespace.idFromName(name))&&release.apns_environment==="production"
    &&preference.enabled===1&&preference.sealed===0&&typeof preference.operation==="string"&&typeof preference.body_hash==="string");
   const apple=watchMomentProtectedApplePolicy(release);
   const consent=await sha256Hex(canonical([preference.revision,preference.operation,preference.body_hash]));
   const coordinate=canonical([scope,admitted.credentialId,admitted.machineGeneration,admitted.haUserHash,admitted.deviceId,
    admitted.registrationId,admitted.apnsTokenSha256,admitted.corePair,consent,release,host.writeNonce]);
   let high=began;
   const assertCurrent=()=>{
    signal.throwIfAborted();
    const now=Date.now();
    need(now>=high&&now<admitted.expiresAtMs);
    high=now;
    sync(admitted.assertCurrent);
    const accepted=readWatchPreferenceAcceptance(actor.storage,scope,preference);
    need(accepted&&accepted.accepted_at_ms<=now);
    return now;
   };
   assertCurrent();
   const sql=actor.storage.sql;
   sql.exec(`CREATE TABLE IF NOT EXISTS shared_watch_first_recipient_v1_alternative (
    id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL, owner_hash TEXT NOT NULL, coordinate TEXT NOT NULL, original TEXT NOT NULL,
    operation_id TEXT NOT NULL, expires_ms INTEGER NOT NULL, key_sha256 TEXT, transcript_sha256 TEXT,status_ms INTEGER
   )`);
   const read=()=>sql.exec<Row>(`SELECT status_ms,generation,owner_hash,coordinate,original,operation_id,expires_ms,key_sha256,transcript_sha256
    FROM shared_watch_first_recipient_v1_alternative WHERE id=1`).toArray()[0];
   if(action==="readback"){
    await actor.storage.sync();
    const observed=read();
    if(!observed||observed.operation_id!==body||observed.coordinate!==coordinate||!observed.key_sha256
     ||!observed.transcript_sha256||assertCurrent()>=observed.expires_ms)return null;
    const result=Object.freeze({state:"verified_key_non_delivery",operation_id:observed.operation_id,
     apple_key_sha256:observed.key_sha256,first_key_transcript_sha256:observed.transcript_sha256});
    return result;
   }
   if(!proof){
    const original=actor.storage.transactionSync(()=>{
     const now=assertCurrent(),previous=read();
     if(previous?.coordinate===coordinate){
      if(previous.key_sha256)return null;
      if(previous.expires_ms>now)return parseStrictJson(previous.original) as WatchMomentNativeChallenge;
     }else if(previous&&(previous.expires_ms>now||previous.generation>=admitted.machineGeneration||
      previous.owner_hash!==admitted.haUserHash||previous.key_sha256!==null))return null;
     // This review path can replace only an expired unadopted challenge
     // for the same owner. Adopting a key permanently fences replacement
     // until the protected actor gains a real ordered retirement port.
     const original:WatchMomentNativeChallenge={...scope,version:1,audience:watchMomentFirstKeyAudience,
      operation_id:crypto.randomUUID(),ha_user_hash:admitted.haUserHash,device_id:admitted.deviceId,registration_id:admitted.registrationId,
      apns_token_sha256:admitted.apnsTokenSha256,apns_environment:release.apns_environment,
      protected_release_receipt_sha256:release.protected_release_receipt_sha256,
      challenge_nonce:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),expires_at_ms:Math.min(now+25_000,admitted.expiresAtMs),
      consent_generation:consent,watch_build:release.signed_build,app_attest_environment:apple.app_attest_environment};
     sql.exec("INSERT OR REPLACE INTO shared_watch_first_recipient_v1_alternative VALUES (1,?,?,?,?,?,?,NULL,NULL,NULL)",
      admitted.machineGeneration,admitted.haUserHash,coordinate,canonical(original),original.operation_id,original.expires_at_ms);
     return original;
    });
    if(!original)return null;
    await actor.storage.sync();
    need(assertCurrent()<original.expires_at_ms&&read()?.original===canonical(original)&&read()?.key_sha256===null);
    return Object.freeze(original);
   }
   const old=read();
   if(!old||old.coordinate!==coordinate||old.operation_id!==proof.operation_id||old.key_sha256||assertCurrent()>=old.expires_ms)return null;
   const original=parseStrictJson(old.original) as WatchMomentNativeChallenge;
   const transcript=watchMomentFirstKeySigningBytes(original);
   const appleVerify=createWidgetFirstKeyAppleVerifier(apple);
   const decision=await appleVerify(Uint8Array.from(atob(proof.attestation_b64),c=>c.charCodeAt(0)),proof.key_id_b64,
    transcript,original.expires_at_ms,signal);
   const evidence=consumeFirstKeyApple(decision,transcript,proof.key_id_b64);
   need(evidence);
   const checked=parseStrictJson(evidence.policy_json) as {app_identifier?:string;bundle_version?:string;launch_validation_category_b64?:string};
   need(checked.app_identifier===apple.app_identifier&&checked.bundle_version===apple.bundle_version
    &&checked.launch_validation_category_b64===apple.launch_validation_category_b64);
   const appleLimit=Math.min(evidence.evidence_expires_at_ms,evidence.status_expires_at_ms);
   const key=await sha256Hex(evidence.key_id_b64), transcriptSha=await sha256Hex(new TextDecoder().decode(transcript));
   const written=actor.storage.transactionSync(()=>{
    const at=assertCurrent();
    need(at<Math.min(old.expires_ms,appleLimit));
    return sql.exec(`UPDATE shared_watch_first_recipient_v1_alternative SET key_sha256=?,transcript_sha256=?,expires_ms=?,status_ms=?
     WHERE id=1 AND coordinate=? AND original=? AND operation_id=? AND expires_ms=? AND key_sha256 IS NULL RETURNING id`,
     key,transcriptSha,Math.min(old.expires_ms,appleLimit),at+300_000,coordinate,old.original,old.operation_id,old.expires_ms).toArray().length===1;
   });
   if(!written)return null;
   committedOperation=old.operation_id;
   await actor.storage.sync();
   const saved=read();
   need(assertCurrent()<Math.min(old.expires_ms,appleLimit)&&saved?.coordinate===coordinate&&saved.key_sha256===key
    &&saved.transcript_sha256===transcriptSha);
   return Object.freeze({state:"verified_key_non_delivery",operation_id:old.operation_id,apple_key_sha256:key,
    first_key_transcript_sha256:transcriptSha});
  }catch{return committedOperation?Object.freeze({state:"outcome_unknown",operation_id:committedOperation}):null;}
 }
 const status=ports.resolveRetainedStatus?.bind(ports);
 async function retainedStatus(operationId:string,opaque:string,signal:AbortSignal){
  if(!status||!uuid.test(operationId)||!(/^[A-Za-z0-9._~-]{1,8192}$/.test(opaque)))return null;
  try{
   const deadline=AbortSignal.any([signal,AbortSignal.timeout(3000)]);
   deadline.throwIfAborted();
   const began=Date.now();
   const a=await status(opaque,operationId,deadline);
   if(!a||!hex.test(a.coordinateHash)||!Number.isSafeInteger(a.issuedMs)||!Number.isSafeInteger(a.expiresMs)||a.issuedMs<1||a.expiresMs<=a.issuedMs)return null;
   const {coordinateHash,issuedMs,expiresMs}=a, current=a.assertCurrent.bind(a);
   await actor.storage.sync();
   const sql=actor.storage.sql;
   const observed=sql.exec<Row>("SELECT * FROM shared_watch_first_recipient_v1_alternative WHERE id=1 AND operation_id=?",operationId).toArray()[0];
   if(!observed?.key_sha256||!observed.transcript_sha256||!observed.status_ms||
    await sha256Hex(observed.coordinate)!==coordinateHash)return null;
   deadline.throwIfAborted();
   sync(current);
   const now=Date.now();
   if(now<Math.max(began,issuedMs,observed.status_ms-300_000)||now>=Math.min(expiresMs,observed.status_ms))return null;
   return Object.freeze({state:"verified_key_non_delivery",operation_id:operationId,
    apple_key_sha256:observed.key_sha256,first_key_transcript_sha256:observed.transcript_sha256});
  }catch{return null;}
 }
 return Object.freeze({retainedStatus,challenge(request:Request,opaque:string){return perform(request,opaque,"challenge","null");},
  register(request:Request,opaque:string,wire:string){return perform(request,opaque,"register",wire);},
  readback(request:Request,opaque:string,operationId:string){return perform(request,opaque,"readback",canonical(operationId));}});
}

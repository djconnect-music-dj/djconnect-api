// Private stable-owner first-key journal. No public mount or new D1 migration.
import {base64Url,sha256Hex} from "../crypto";
import {closed,hex,id} from "../surface-push/issuer-wire";
import {canonical,need,parseStrictJson} from "../surface-push/wire";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {WatchRestoreAuthority,type WatchPreferenceState} from "./restore-authority";
import {readCurrentWatchMomentFacts} from "./moment-current-facts";
import {readWatchPreferenceAcceptance} from "./preference-acceptance";
import {boundedWork} from "../watch-moment/service";
import {issueWatchMomentRecipientAfterApple,readVerifiedWatchMomentRecipient,verifyWatchMomentRecipient,watchMomentFirstKeyAudience,watchMomentFirstKeySigningBytes,
 watchMomentProtectedApplePolicy,watchMomentRole,type WatchMomentNativeChallenge,type WatchMomentNativeTrust,type WatchMomentPostKeySigningPort} from "./moment-recipient-admission";

const stale="watch_moment_first_key_unavailable";
const windowMs=120_000;
const graceMs=86_400_000;
const capacity=128;
const signable=(value:unknown):value is number=>typeof value==="number"&&Number.isSafeInteger(value)&&value>0;
const hash=(value:unknown)=>typeof value==="string"&&/^[a-f0-9]{64}$/.test(value);
const wireFields=["version","scope","operation_id","consent_generation","first_key_transcript_sha256","apple_key_sha256"] as const;
const proofFields=["version","operation_id","key_id_b64","attestation_b64"] as const;
const durableFields=["receipt","consent_revision","consent_operation","consent_body_sha256","consent_committed_at_ms"] as const;

export interface WatchMomentNativeReceiptQuery {
 version:1;
 scope:typeof watchMomentRole;
 operation_id:string;
 consent_generation:string;
 first_key_transcript_sha256:string;
 apple_key_sha256:string;
}
export interface WatchMomentNativeReceipt extends WatchMomentNativeReceiptQuery {
 state:"retained";
 expires_at_ms:number;
}

interface CurrentRecipient {
 id:string;
 token_hash:string;
 owner:string;
 device:string;
 realm:"sandbox"|"production";
}
interface WatchMomentReceiptScopeOptions {
 db:D1Database;
 actor:DurableObjectState;
 namespace:Pick<DurableObjectNamespace,"idFromName">;
 scope:WatchDispatchScope;
 // Exact trusted installation principal & Watch tuple, never from a request body.
 credentialId:string;
 haUserHash:string;
 deviceId:string;
 trust:Omit<WatchMomentNativeTrust,"grantIssuer">;
 now():number;
}
/** Server-pinned metadata only. It cannot confer write or signing authority. */
export interface WatchMomentProtectedReadPin {
 installation:string;
 publicKeySha256:string;
 expiresAtMs:number;
 assertCurrent():void;
}
export interface WatchMomentNativeReceiptOwnerOptions extends WatchMomentReceiptScopeOptions {
 trust:WatchMomentNativeTrust;
 // The old presigned path is available only to direct offline verification
 // fixtures. It is not a dependency of the named protected composition.
 resolveSignedGrant?(original:Readonly<WatchMomentNativeChallenge>,appleKeySha256:string,signal:AbortSignal):Promise<unknown>;
 postKeyIssuer?:WatchMomentPostKeySigningPort&WatchMomentProtectedReadPin;
}
export interface WatchMomentProtectedReceiptReaderOptions extends WatchMomentReceiptScopeOptions {
 issuer:WatchMomentProtectedReadPin;
 expectedSelection?:Readonly<WatchMomentNativeReceiptSelection>;
}
export interface WatchMomentProtectedReceiptReader {
 readonly kind:"protected_watch_moment_receipt_reader";
 status:WatchMomentNativeReceiptOwner["status"];
}

export interface WatchMomentNativeReceiptSelection {
 consent_generation:string;
 registration_id:string;
 apns_token_sha256:string;
 apns_environment:"sandbox"|"production";
 protected_release_receipt_sha256:string;
}

export interface WatchMomentNativeReceiptOwner {
 challenge(signal:AbortSignal,selection?:Readonly<WatchMomentNativeReceiptSelection>):Promise<Readonly<WatchMomentNativeChallenge>|null>;
 register(proof:unknown,signal:AbortSignal,selection?:Readonly<WatchMomentNativeReceiptSelection>):Promise<Readonly<WatchMomentNativeReceipt>|null>;
 status(query:unknown,signal:AbortSignal,selection?:Readonly<WatchMomentNativeReceiptSelection>):Promise<Readonly<WatchMomentNativeReceipt>|null>;
 /** True negative action called by the authorized owner before releasing a
  * token rotation / unlink / re-pair. No positive trust is synthesized. */
 invalidate(signal:AbortSignal):Promise<boolean>;
}

interface Live {
 scope:WatchDispatchScope;
 consent:WatchPreferenceState;
 consent_generation:string;
 recipient:CurrentRecipient;
 registry_sha256:string;
 acceptedAtMs:number|null;
 authority:WatchRestoreAuthority|null;
}

interface DurableEvidence {
 receipt:Readonly<WatchMomentNativeReceipt>;
 consent_revision:number;
 consent_operation:string;
 consent_body_sha256:string;
 consent_committed_at_ms:number;
}
export interface CurrentDurableWatchMomentRecipient {
 original:Readonly<WatchDispatchScope&{
  ha_user_hash:string;device_id:string;registration_id:string;apns_token_sha256:string;apns_environment:"sandbox"|"production";
  protected_release_receipt_sha256:string;
 }>;
 grant:Readonly<Omit<DurableEvidence,"receipt">>;
 proof_binding_sha256:string;
 expires_at_ms:number;
}

type Journal = {operation_id:string;scope_binding:string;registry_sha256:string;consent_generation:string;
 state:string;challenge_json:string|null;challenge_expires_at_ms:number;receipt_json:string|null;receipt_sha256:string|null;
 receipt_expires_at_ms:number|null;retired_at_ms:number|null};
// Object brand only. It vouches for the reader, never for a grant. Recreating
// the reader after restart still has to load the checked stable durable record.
type ReceiptReader=(signal:AbortSignal)=>Promise<Readonly<CurrentDurableWatchMomentRecipient>|null>;
const durableReaders=new WeakMap<WatchMomentNativeReceiptOwner,ReceiptReader>();
const protectedReaders=new WeakMap<WatchMomentProtectedReceiptReader,ReceiptReader>();
const legacyTable="watch_moment_native_receipt_v1";
const protectedTable="watch_moment_native_receipt_protected_v2";
// A running actor does not parallelize signing for the same pending original.
// This is not a durable lease: the existing exact SQLite consume still owns
// receipt uniqueness after restart and the Core protocol never retries proof.
const protectedInFlight=new WeakMap<DurableObjectStorage,Set<string>>();
function reserveProtectedRun(storage:DurableObjectStorage,operation:string) {
 let running=protectedInFlight.get(storage);
 if(!running){running=new Set();protectedInFlight.set(storage,running);}
 if(running.has(operation))return null;
 running.add(operation);
 return ()=>{running.delete(operation);};
}
function hexDigest(bytes:Uint8Array<ArrayBuffer>) {return crypto.subtle.digest("SHA-256",bytes).then(raw=>Array.from(new Uint8Array(raw),b=>b.toString(16).padStart(2,"0")).join(""));}
const tuple=(scope:WatchDispatchScope)=>watchDispatchScopeBinding(scope)!;

export function decodeWatchMomentNativeReceiptQuery(value:unknown):WatchMomentNativeReceiptQuery {
 closed(value,wireFields);
 need(value.version===1&&value.scope===watchMomentRole);
 id(value.operation_id);
 for(const field of ["consent_generation","first_key_transcript_sha256","apple_key_sha256"])hex(value[field]);
 return value as unknown as WatchMomentNativeReceiptQuery;
}

function decodeReceipt(value:unknown):WatchMomentNativeReceipt {
 closed(value,[...wireFields,"state","expires_at_ms"]);
 const {state,expires_at_ms,...q}=value;
 need(state==="retained"&&signable(expires_at_ms));
 return {...decodeWatchMomentNativeReceiptQuery(q),state,expires_at_ms};
}

function durableEvidence(raw:string):DurableEvidence {
 const value=parseStrictJson(raw);
 closed(value,durableFields);
 need(canonical(value)===raw&&signable(value.consent_revision)&&signable(value.consent_committed_at_ms));
 id(value.consent_operation);hex(value.consent_body_sha256);
 return {receipt:decodeReceipt(value.receipt),consent_revision:value.consent_revision,consent_operation:value.consent_operation,
  consent_body_sha256:value.consent_body_sha256,consent_committed_at_ms:value.consent_committed_at_ms};
}

export function decodeWatchMomentNativeProof(value:unknown) {
 closed(value,proofFields);need(value.version===1,stale,403);id(value.operation_id);
 const key=value.key_id_b64,attestation=value.attestation_b64;
 need(typeof key==="string"&&/^[A-Za-z0-9+/]{43}=$/.test(key),stale,403);
 need(typeof attestation==="string"&&attestation.length>0&&attestation.length<=12_288,stale,403);
 const rawKey=atob(key),rawAttestation=atob(attestation);
 need(rawKey.length===32&&btoa(rawKey)===key&&rawAttestation.length>0&&rawAttestation.length<=9216&&
  btoa(rawAttestation)===attestation,stale,403);
 return Object.freeze({version:1 as const,operation_id:value.operation_id,key_id_b64:key,attestation_b64:attestation});
}

export function isWatchMomentProtectedReceiptReader(value:unknown):value is WatchMomentProtectedReceiptReader {
 return !!value&&typeof value==="object"&&protectedReaders.has(value as WatchMomentProtectedReceiptReader);
}
export async function readDurableWatchMomentRecipient(owner:WatchMomentNativeReceiptOwner|WatchMomentProtectedReceiptReader,signal:AbortSignal) {
 const read=isWatchMomentProtectedReceiptReader(owner)?protectedReaders.get(owner):durableReaders.get(owner);
 return (await read?.(signal))??null;
}

export function createWatchMomentProtectedReceiptReader(selected?:WatchMomentProtectedReceiptReaderOptions):WatchMomentProtectedReceiptReader {
 const api=receiptAccess(undefined,selected);
 const reader=Object.freeze({kind:"protected_watch_moment_receipt_reader" as const,status:api.status});
 const read=durableReaders.get(api);
 if(read&&selected?.issuer)protectedReaders.set(reader,read);
 return reader;
}
export function createWatchMomentNativeReceiptOwner(selected?:WatchMomentNativeReceiptOwnerOptions):WatchMomentNativeReceiptOwner {
 return receiptAccess(selected,undefined);
}
function receiptAccess(writer:WatchMomentNativeReceiptOwnerOptions|undefined,reader:WatchMomentProtectedReceiptReaderOptions|undefined):WatchMomentNativeReceiptOwner {
 const selected=writer??reader,signer=writer?.postKeyIssuer,pin=reader?.issuer??signer;
 if(!selected||reader&&!pin)return Object.freeze({challenge:async()=>null,register:async()=>null,status:async()=>null,invalidate:async()=>false});
 const authority=Object.freeze({scope:Object.freeze({...selected.scope}),
  trust:Object.freeze({release:Object.freeze({...selected.trust.release}),assertCurrent:selected.trust.assertCurrent}),
  db:selected.db,actor:selected.actor,namespace:selected.namespace,credentialId:selected.credentialId,haUserHash:selected.haUserHash,
  deviceId:selected.deviceId,now:selected.now});
 const {scope,db,actor,namespace,trust}=authority;
 // Readers retain only the public policy coordinates, never a signer object.
 const issuer=pin&&Object.freeze({installation:pin.installation,publicKeySha256:pin.publicKeySha256,
  expiresAtMs:pin.expiresAtMs,assertCurrent:pin.assertCurrent});
 const expectedSelection=reader?.expectedSelection&&Object.freeze({...reader.expectedSelection});
 const table=issuer?protectedTable:legacyTable;
 const hasProtectedTable=()=>actor.storage.sql.exec("SELECT name FROM sqlite_schema WHERE type='table' AND name=?",protectedTable).toArray().length===1;
 function synchronous(result:unknown) {
  if(result instanceof Promise)void result.catch(()=>{});
  need(result===undefined,stale,403);
 }
 function current(signal:AbortSignal) {
  need(signal instanceof AbortSignal&&!signal.aborted,stale,403);
  const at=authority.now();
  need(signable(at),stale,403);synchronous(trust.assertCurrent());
  if(issuer){
   hex(issuer.publicKeySha256);
   need(issuer.installation===scope.installation&&issuer.publicKeySha256!==scope.key_fingerprint&&
    signable(issuer.expiresAtMs)&&at<issuer.expiresAtMs,stale,403);
   synchronous(issuer.assertCurrent());
  } else {
   // Offline legacy behavior is never a fallback after the stable actor has
   // opened its protected journal, even if a legacy row already existed.
   need(!hasProtectedTable(),stale,403);
  }
  return at;
 }
 async function open(signal:AbortSignal) {
  current(signal);
  const name=await watchRestoreActorName(scope);
  need(name&&actor.id.equals(namespace.idFromName(name)),stale,403);
  current(signal);
  const sql=actor.storage.sql,baseBinding=tuple(scope);
  if(reader)need(hasProtectedTable(),stale,403); // no CREATE/read-side migration
  const binding=issuer?await sha256Hex(canonical(["DJC-WATCH-MOMENTS-JOURNAL-POLICY-V2",baseBinding,issuer.publicKeySha256,
   authority.credentialId,authority.haUserHash,authority.deviceId,trust.release])):baseBinding;
  current(signal);
  if(!reader)sql.exec(`CREATE TABLE IF NOT EXISTS ${table} (
   operation_id TEXT PRIMARY KEY NOT NULL, scope_binding TEXT NOT NULL,registry_sha256 TEXT NOT NULL,consent_generation TEXT NOT NULL,
   state TEXT NOT NULL CHECK(state IN ('pending','retained','retired')),challenge_json TEXT,challenge_expires_at_ms INTEGER NOT NULL,
   receipt_json TEXT,receipt_sha256 TEXT,receipt_expires_at_ms INTEGER,retired_at_ms INTEGER,
   ${issuer?"base_scope_binding TEXT NOT NULL,":""}
   CHECK((state='pending' AND challenge_json IS NOT NULL AND receipt_json IS NULL) OR
     (state='retained' AND challenge_json IS NULL AND receipt_json IS NOT NULL AND receipt_sha256 IS NOT NULL AND receipt_expires_at_ms IS NOT NULL) OR
     (state='retired' AND challenge_json IS NULL AND receipt_json IS NULL AND retired_at_ms IS NOT NULL)))`);
  const restore=issuer?null:new WatchRestoreAuthority(actor.storage);
  return {sql,restore,binding,baseBinding};
 }
 type Local=Awaited<ReturnType<typeof open>>;
 function competingPolicy(local:Local) {
  return !!issuer&&local.sql.exec(`SELECT operation_id FROM ${table} WHERE base_scope_binding=? AND scope_binding<>? AND state<>'retired' LIMIT 1`,
   local.baseBinding,local.binding).toArray().length!==0;
 }
 function retire(local:Local,at:number,op?:string) {
  if(reader)return; // even valid reads never tombstone any row
  local.sql.exec(`UPDATE ${table} SET state='retired',challenge_json=NULL,receipt_json=NULL,
   receipt_sha256=NULL,receipt_expires_at_ms=NULL,retired_at_ms=? WHERE scope_binding=? AND state<>'retired'${op?" AND operation_id=?":""}`,
   at,local.binding,...(op?[op]:[]));
 }
 function retireObserved(local:Local,signal:AbortSignal,op:string) {
  if(!reader)actor.storage.transactionSync(()=>retire(local,current(signal),op));
 }
 async function observe(local:Local,signal:AbortSignal):Promise<Live|null> {
  const at=current(signal),release=watchMomentProtectedApplePolicy(trust.release);
  id(authority.credentialId);hex(authority.haUserHash);
  need(/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(authority.deviceId),stale,403);
  const row=await readCurrentWatchMomentFacts(db,scope,authority.credentialId,authority.haUserHash,authority.deviceId,trust.release.apns_environment);
  current(signal);
  if(!row||row.enabled!==1||row.sealed!==0||!signable(row.revision)||!hash(row.body_hash)||
   !row.operation||!hash(row.token_hash)||row.realm!==trust.release.apns_environment||
   (!issuer&&local.restore?.classifyObservation(scope,row)!=="confirmed"))return null;
  const {revision,operation,body_hash,enabled,sealed}=row;
  const consent={revision,operation,body_hash,enabled,sealed};
  const consent_generation=await sha256Hex(canonical([revision,operation,body_hash]));
  const recipient={id:row.id,owner:row.owner,device:row.device,realm:row.realm,token_hash:row.token_hash};
  const acceptedAtMs=issuer?readWatchPreferenceAcceptance(actor.storage,scope,consent)?.accepted_at_ms??null:null;
  if(issuer){hex(issuer.publicKeySha256);if(acceptedAtMs===null||acceptedAtMs>current(signal))return null;}
  const registry_sha256=await sha256Hex(canonical(["DJC-WATCH-MOMENTS-DURABLE-REGISTRY-V1",tuple(scope),authority.credentialId,
   recipient,consent_generation,trust.release.protected_release_receipt_sha256,release.bundle_version,release.app_attest_environment,
   ...(issuer?["AFTER_VERIFIED_WATCH_APPLE",issuer.publicKeySha256,acceptedAtMs]:[])]));
  need(current(signal)>=at,stale,403);
  return {scope,consent,consent_generation,recipient,registry_sha256,acceptedAtMs,authority:local.restore};
 }
 function agrees(local:Local,row:Journal,live:Live|null) {
  return !!live&&row.scope_binding===local.binding&&row.registry_sha256===live.registry_sha256&&row.consent_generation===live.consent_generation;
 }
 function allowsSelection(live:Live,selected?:Readonly<WatchMomentNativeReceiptSelection>) {
  return !selected||selected.consent_generation===live.consent_generation&&selected.registration_id===live.recipient.id&&
   selected.apns_token_sha256===live.recipient.token_hash&&selected.apns_environment===live.recipient.realm&&
   selected.protected_release_receipt_sha256===trust.release.protected_release_receipt_sha256;
 }
 function exactOriginal(row:Journal,live:Live) {
  need(row.challenge_json,stale,403);
  const original=Object.freeze(parseStrictJson(row.challenge_json) as WatchMomentNativeChallenge);
  need(canonical(original)===row.challenge_json&&original.operation_id===row.operation_id&&original.consent_generation===live.consent_generation&&
   original.expires_at_ms===row.challenge_expires_at_ms&&watchDispatchScopeBinding(original)===tuple(scope)&&
   original.ha_user_hash===live.recipient.owner&&original.device_id===live.recipient.device&&
   original.registration_id===live.recipient.id&&original.apns_token_sha256===live.recipient.token_hash&&original.apns_environment===live.recipient.realm&&
   original.protected_release_receipt_sha256===trust.release.protected_release_receipt_sha256&&original.watch_build===trust.release.signed_build&&
   original.app_attest_environment===(live.recipient.realm==="sandbox"?"development":"production"),stale,403);
  return original;
 }
 function liveTransaction(live:Live,signal:AbortSignal) {
  const at=current(signal);
  if(issuer)need(live.acceptedAtMs!==null&&readWatchPreferenceAcceptance(actor.storage,scope,live.consent)?.accepted_at_ms===live.acceptedAtMs&&
   live.acceptedAtMs<=at,stale,403);
  else need(live.authority?.classifyObservation(scope,live.consent)==="confirmed",stale,403);
  return at;
 }
 function get(local:Local,op:string) {
  return local.sql.exec<Journal>(`SELECT * FROM ${table} WHERE operation_id=? AND scope_binding=?`,op,local.binding).toArray()[0];
 }
 async function findCurrentEvidence(local:Local,signal:AbortSignal,op?:string) {
  const row=op?get(local,op):local.sql.exec<Journal>(`SELECT * FROM ${table} WHERE scope_binding=? AND state='retained' LIMIT 1`,local.binding).toArray()[0];
  if(!row||row.state!=="retained")return null;
  const live=await observe(local,signal);
  const at=current(signal);
  if(!row.receipt_json||!hash(row.receipt_sha256)||!signable(row.receipt_expires_at_ms)||at>=row.receipt_expires_at_ms||!agrees(local,row,live)){
   retireObserved(local,signal,row.operation_id);return null;
  }
  if(await sha256Hex(row.receipt_json)!==row.receipt_sha256){retireObserved(local,signal,row.operation_id);return null;}
  let evidence:DurableEvidence;
  try {evidence=durableEvidence(row.receipt_json);}
  catch {retireObserved(local,signal,row.operation_id);return null;}
  const revalidated=await observe(local,signal);
  if(!agrees(local,row,revalidated)){retireObserved(local,signal,row.operation_id);return null;}
  const rehydrate=()=>{
   const live=revalidated!;
   const time=liveTransaction(live,signal),latest=get(local,row.operation_id);
   need(latest?.state==="retained"&&latest.receipt_sha256===row.receipt_sha256&&evidence.receipt.expires_at_ms===row.receipt_expires_at_ms&&
    evidence.receipt.operation_id===row.operation_id&&evidence.receipt.consent_generation===live.consent_generation&&
    evidence.consent_revision===live.consent.revision&&evidence.consent_operation===live.consent.operation&&
    evidence.consent_body_sha256===live.consent.body_hash&&(!issuer||evidence.consent_committed_at_ms===live.acceptedAtMs)&&
    time<evidence.receipt.expires_at_ms,stale,403);
   return {evidence,live,proofBinding:latest.receipt_sha256};
  };
  return reader?rehydrate():actor.storage.transactionSync(rehydrate);
 }
 const api:WatchMomentNativeReceiptOwner=Object.freeze({
  async challenge(signal:AbortSignal,selection?:Readonly<WatchMomentNativeReceiptSelection>) {
   if(reader)return null;
   try {
    const local=await open(signal),live=await observe(local,signal);
    if(!live){actor.storage.transactionSync(()=>retire(local,current(signal)));return null;}
    if(!allowsSelection(live,selection))return null;
    return actor.storage.transactionSync(()=>{
     const at=liveTransaction(live,signal),sql=local.sql;
     if(competingPolicy(local))return null;
     // Rotation must fence the old policy before a different binding can write.
     sql.exec(`DELETE FROM ${table} WHERE scope_binding=? AND state='retired' AND retired_at_ms<=?`,local.binding,at-2*graceMs);
     for(const row of sql.exec<Journal>(`SELECT * FROM ${table} WHERE scope_binding=? AND state<>'retired'`,local.binding).toArray()) {
      if(!agrees(local,row,live)|| (row.state==="retained"?(row.receipt_expires_at_ms??0):(row.challenge_expires_at_ms))<=at){retire(local,at,row.operation_id);continue;}
      if(row.state==="retained")return null;
      if(row.state==="pending"&&row.challenge_json)return exactOriginal(row,live);
     }
     const orig:WatchMomentNativeChallenge={...scope,version:1,audience:watchMomentFirstKeyAudience,operation_id:crypto.randomUUID(),
      ha_user_hash:live.recipient.owner,device_id:live.recipient.device,registration_id:live.recipient.id,apns_token_sha256:live.recipient.token_hash,
      apns_environment:live.recipient.realm,protected_release_receipt_sha256:trust.release.protected_release_receipt_sha256,
      challenge_nonce:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),expires_at_ms:at+windowMs,
      consent_generation:live.consent_generation,watch_build:trust.release.signed_build,
      app_attest_environment:trust.release.apns_environment==="sandbox"?"development":"production"};
     const inserted=sql.exec(`INSERT OR IGNORE INTO ${table} (operation_id,scope_binding,registry_sha256,consent_generation,
      state,challenge_json,challenge_expires_at_ms${issuer?",base_scope_binding":""}) SELECT ?,?,?,?,'pending',?,?${issuer?",?":""} WHERE
      (SELECT count(*) FROM ${table})<${capacity} RETURNING operation_id`,orig.operation_id,local.binding,live.registry_sha256,
      live.consent_generation,canonical(orig),orig.expires_at_ms,...(issuer?[local.baseBinding]:[])).toArray().length===1;
     return inserted?Object.freeze(orig):null;
    });
   } catch {return null;}
  },
  async register(value:unknown,signal:AbortSignal,selection?:Readonly<WatchMomentNativeReceiptSelection>) {
   if(!writer)return null;
   let releaseFlight:(()=>void)|null=null;
   try {
    const proof=decodeWatchMomentNativeProof(value);
    const keyHash=await sha256Hex(proof.key_id_b64),local=await open(signal),row=get(local,proof.operation_id);
    if(!row||row.state!=="pending"||!row.challenge_json||row.challenge_expires_at_ms<=current(signal))return null;
    const exact=()=>get(local,row.operation_id)?.challenge_json===row.challenge_json;
    const initial=await observe(local,signal);
    if(!agrees(local,row,initial)){retireObserved(local,signal,row.operation_id);return null;}
    if(!allowsSelection(initial!,selection))return null;
    const original=exactOriginal(row,initial!);
    const remaining=Math.min(8_000,row.challenge_expires_at_ms-current(signal));
    if(remaining<=0)return null;
    const work=AbortSignal.any([signal,AbortSignal.timeout(remaining)]);
    const verifyTrust={...trust,grantIssuer:writer.trust.grantIssuer,assertCurrent(){liveTransaction(initial!,work);need(exact(),stale,403);}};
    async function readAccepted() {
     const observed=await observe(local,work);
     if(!agrees(local,row,observed)){actor.storage.transactionSync(()=>retire(local,current(work),row.operation_id));return null;}
     if(!exact()||!observed||observed.acceptedAtMs===null||!observed.consent.operation||!observed.consent.body_hash)return null;
     liveTransaction(observed,work);
     return {revision:observed.consent.revision,operation:observed.consent.operation,bodySha256:observed.consent.body_hash,
      acceptedAtMs:observed.acceptedAtMs};
    }
    let verified;
    if(signer){
     releaseFlight=reserveProtectedRun(actor.storage,row.operation_id);
     if(!releaseFlight)return null;
     verified=await issueWatchMomentRecipientAfterApple(original,proof,verifyTrust,readAccepted,signer,work);
    }else {
     if(!writer.resolveSignedGrant)return null;
     const signedGrant=await boundedWork(writer.resolveSignedGrant(original,keyHash,work),work);
     need(exact(),stale,403);
     verified=await verifyWatchMomentRecipient(original,proof,signedGrant,verifyTrust,work);
    }
    const retained=verified&&readVerifiedWatchMomentRecipient(verified,current(signal));
    if(!retained)return null;
    const live=await observe(local,signal);
    if(!agrees(local,row,live)){retireObserved(local,signal,row.operation_id);return null;}
    const first_key_transcript_sha256=await hexDigest(watchMomentFirstKeySigningBytes(original));
    const {consent_revision,consent_operation,consent_body_sha256,consent_committed_at_ms}=retained.grant;
    need(retained.grant.first_key_transcript_sha256===first_key_transcript_sha256&&retained.grant.apple_key_sha256===keyHash&&
     consent_revision===live!.consent.revision&&consent_operation===live!.consent.operation&&consent_body_sha256===live!.consent.body_hash&&
     (!issuer||consent_committed_at_ms===live!.acceptedAtMs),stale,403);
    const receipt:WatchMomentNativeReceipt={version:1,scope:watchMomentRole,state:"retained",operation_id:row.operation_id,
     consent_generation:row.consent_generation,first_key_transcript_sha256,apple_key_sha256:keyHash,expires_at_ms:retained.expires_at_ms};
    const payload=canonical({receipt,consent_revision,consent_operation,consent_body_sha256,consent_committed_at_ms}),seal=await sha256Hex(payload);
    const settled=actor.storage.transactionSync(()=>{
     const at=liveTransaction(live!,signal);
     need(at<Math.min(row.challenge_expires_at_ms,receipt.expires_at_ms),stale,403);
     return local.sql.exec(`UPDATE ${table} SET state='retained',challenge_json=NULL,receipt_json=?,
      receipt_sha256=?,receipt_expires_at_ms=? WHERE operation_id=? AND scope_binding=? AND state='pending' AND challenge_json=?
      AND registry_sha256=? AND consent_generation=? AND challenge_expires_at_ms=? RETURNING operation_id`,payload,seal,receipt.expires_at_ms,
      row.operation_id,local.binding,row.challenge_json,row.registry_sha256,row.consent_generation,row.challenge_expires_at_ms).toArray().length===1;
    });
    if(!settled)return null; // No register retry or alternate proof can recover the ACK.
    const after=await findCurrentEvidence(local,signal,row.operation_id);
    return after?Object.freeze(after.evidence.receipt):null;
   } catch {return null;} finally {releaseFlight?.();}
  },
  async status(query:unknown,signal:AbortSignal,selection?:Readonly<WatchMomentNativeReceiptSelection>) {
   try {
    const expected=decodeWatchMomentNativeReceiptQuery(query),local=await open(signal);
    const result=await findCurrentEvidence(local,signal,expected.operation_id);
    const receipt=result?.evidence.receipt;
    return receipt&&result&&allowsSelection(result.live,selection)&&allowsSelection(result.live,expectedSelection)&&wireFields.every(key=>receipt[key]===expected[key])?Object.freeze(receipt):null;
   } catch {return null;}
  },
  async invalidate(signal:AbortSignal) {
   if(reader)return false;
   try {
    const local=await open(signal);
    return actor.storage.transactionSync(()=>{
     if(competingPolicy(local))return false;
     retire(local,current(signal));return true;
    });
   } catch {return false;}
  },
 });
 durableReaders.set(api,async signal=>{
  try {
   const result=await findCurrentEvidence(await open(signal),signal);
   if(!result)return null;
   const {live,evidence,proofBinding}=result;
   if(!allowsSelection(live,expectedSelection))return null;
   const {consent_revision,consent_operation,consent_body_sha256,consent_committed_at_ms}=evidence;
   return Object.freeze({original:Object.freeze({...scope,ha_user_hash:live.recipient.owner,device_id:live.recipient.device,
    registration_id:live.recipient.id,apns_token_sha256:live.recipient.token_hash,apns_environment:live.recipient.realm,
    protected_release_receipt_sha256:trust.release.protected_release_receipt_sha256}),
    grant:Object.freeze({consent_revision,consent_operation,consent_body_sha256,consent_committed_at_ms}),
    proof_binding_sha256:proofBinding!,expires_at_ms:evidence.receipt.expires_at_ms});
  } catch {return null;}
 });
 return api;
}

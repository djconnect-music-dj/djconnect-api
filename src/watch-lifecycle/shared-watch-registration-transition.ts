import { cryptoRandomId, encryptSecret, sha256Hex } from "../crypto";
import { consumeFirstKeyApple, createWidgetFirstKeyAppleVerifier } from "../native-push/first-key-apple";
import { canonical, parseStrictJson } from "../surface-push/wire";
import { watchDispatchScopeBinding, watchRestoreActorName, type WatchDispatchScope } from "./dispatch-identity";
import { readDurableWatchMomentRecipient, type WatchMomentNativeReceiptOwner } from "./moment-native-receipt-owner";
import { watchMomentProtectedApplePolicy, type ProtectedWatchMomentRelease } from "./moment-recipient-admission";
import { boundedWork } from "../watch-moment/service";

const role = "watch_moment_alert";
const audience = "djconnect-native-watch-registration-transition-v1";
const hex = /^[0-9a-f]{64}$/;
const id = /^[A-Za-z0-9._~-]{1,160}$/;
const token = /^[0-9a-f]{64}$/;
const fields = ["version", "audience", "role", "action", "scope", "operation", "credential", "machine_generation",
 "owner", "device", "realm", "release", "receipt", "old_registration", "old_token", "old_nonce", "new_token", "expires_ms"];
interface Command {
 version:1;audience:typeof audience;role:typeof role;action:"protect"|"rotate"|"delete";scope:WatchDispatchScope;
 operation:string;credential:string;machine_generation:number;owner:string;device:string;realm:"sandbox"|"production";
 release:string;receipt:string;old_registration:string;old_token:string;old_nonce:string;new_token:string|null;expires_ms:number;
}
export interface WatchRegistrationTransitionOwner {
 db:D1Database;actor:DurableObjectState;namespace:Pick<DurableObjectNamespace,"idFromName">;
 scope:WatchDispatchScope;credential:string;machineGeneration:number;owner:string;device:string;
 release:Readonly<ProtectedWatchMomentRelease>;nativeReceiptOwner:WatchMomentNativeReceiptOwner;
 encryptionKey:string;
 /** Private actor composition must also exclude ordinary bearer-only writes. */
 assertCurrent():void;
}
const bytes = (value:unknown)=>Uint8Array.from(new TextEncoder().encode(canonical(value)));
export const watchRegistrationTransitionSigningBytes=(command:unknown)=>bytes(["DJC-WATCH-REGISTRATION-TRANSITION-V1",command]);
export const watchRegistrationAppleTranscript=(command:unknown)=>bytes(["DJC-WATCH-REGISTRATION-APPLE-FIRST-KEY-V1",command]);
const validCounter=(n:number)=>Number.isSafeInteger(n)&&n>0;
const isHex=(s:unknown)=>typeof s==="string"&&hex.test(s);

export function decodeWatchRegistrationTransition(wire:string,now:number):Command|null {
 try {
  if(typeof wire!=="string"||wire.length>2048)return null;
  const c=parseStrictJson(wire) as Command;
  if(!c||Object.keys(c).length!==fields.length||!fields.every(f=>Object.hasOwn(c,f))||canonical(c)!==wire||
   c.version!==1||c.audience!==audience||c.role!==role||!["protect","rotate","delete"].includes(c.action)||
   !c.scope||Object.keys(c.scope).length!==5||!watchDispatchScopeBinding(c.scope)||
   ![c.operation,c.credential,c.old_registration].every(f=>typeof f==="string"&&id.test(f))||
   !validCounter(c.machine_generation)||!/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(c.device)||
   typeof c.device!=="string"||!["sandbox","production"].includes(c.realm)||
   ![c.owner,c.release,c.receipt,c.old_token,c.old_nonce].every(isHex)||
   !validCounter(now)||!validCounter(c.expires_ms)||c.expires_ms<=now||c.expires_ms-now>30_000||
   (c.action==="rotate"? !isHex(c.new_token)||c.new_token===c.old_token : c.new_token!==null))return null;
  return Object.freeze({...c,scope:Object.freeze(c.scope)});
 } catch{return null;}
}

export async function verifyWatchRegistrationTransitionSignature(command:Command,signature:Uint8Array<ArrayBuffer>,spki:Uint8Array<ArrayBuffer>) {
 if(signature.length!==64||spki.length!==91)return false;
 const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",spki)),b=>b.toString(16).padStart(2,"0")).join("");
 if(digest!==command.scope.key_fingerprint)return false;
 const key=await crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
 return crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,watchRegistrationTransitionSigningBytes(command));
}

/** The owner table stores only old registration coordinates, never the token or Apple evidence. */
const fenceTable="shared_watch_registration_fence_v1";
function openFence(actor:DurableObjectState) {
 const sql=actor.storage.sql;
 sql.exec(`CREATE TABLE IF NOT EXISTS ${fenceTable}(scope TEXT NOT NULL,operation TEXT NOT NULL,registration TEXT NOT NULL,
  token_hash TEXT NOT NULL,nonce_hash TEXT NOT NULL,PRIMARY KEY(scope,operation),UNIQUE(scope,registration,token_hash,nonce_hash))`);
 return sql;
}

/** Private and default dark: no HTTP mount, key, credential or bearer adapter. */
export function createSharedWatchRegistrationTransition(ports?:WatchRegistrationTransitionOwner) {
 return async(wire:string,signature:Uint8Array<ArrayBuffer>,replacement:string|null,keyId:string|null,
  attestation:Uint8Array<ArrayBuffer>|null,signal:AbortSignal):Promise<"denied"|"unknown"|"committed">=>{
  if(!ports||signature.length!==64||attestation&&attestation.length>9216)return "denied";
  const signed=Uint8Array.from(signature), nativeProof=attestation&&Uint8Array.from(attestation);
  let fenced=false;
  try {
   const started=Date.now(), c=decodeWatchRegistrationTransition(wire,started);
   if(!c)return "denied";
   const scope=watchDispatchScopeBinding(ports.scope);
   if(!scope||watchDispatchScopeBinding(c.scope)!==scope||c.credential!==ports.credential||
    c.machine_generation!==ports.machineGeneration||c.owner!==ports.owner||c.device!==ports.device||
    c.realm!==ports.release.apns_environment||c.release!==ports.release.protected_release_receipt_sha256)return "denied";
   const current=()=>{
    signal.throwIfAborted();
    const result:unknown=ports.assertCurrent();
    if(result instanceof Promise)void result.catch(()=>{});
    const at=Date.now();
    if(result!==undefined||at<started||at>=c.expires_ms)throw Error("watch_registration_not_current");
   };
   const name=await watchRestoreActorName(c.scope);
   current();
   if(!name||!ports.actor.id.equals(ports.namespace.idFromName(name)))return "denied";
   const sql=openFence(ports.actor);
   const seen=()=>sql.exec(`SELECT 1 FROM ${fenceTable} WHERE scope=? AND
    (operation=? OR (registration=? AND token_hash=? AND nonce_hash=?))`,scope,c.operation,c.old_registration,c.old_token,c.old_nonce).toArray().length!==0;
   if(seen())return "denied";
   const policy=watchMomentProtectedApplePolicy(ports.release);
   const issuer=await boundedWork(ports.db.prepare(`SELECT w.public_spki_hex FROM watch_lifecycle_issuer w JOIN install_tokens i
    ON i.id=? AND i.ha_install_id=w.installation AND i.disabled=0 WHERE w.installation=? AND w.epoch=?
    AND w.key_fingerprint=? AND w.scope='watch-lifecycle' AND w.active=1`)
    .bind(c.credential,c.scope.installation,c.scope.epoch,c.scope.key_fingerprint).first<{public_spki_hex:string}>(),signal);
   current();
   if(!issuer||!/^[a-f0-9]{182}$/.test(issuer.public_spki_hex)||
    !await verifyWatchRegistrationTransitionSignature(c,signed,Uint8Array.from(issuer.public_spki_hex.match(/../g)!,x=>parseInt(x,16))))return "denied";
   current();
   const observe=async()=>{
    const r=await boundedWork(readDurableWatchMomentRecipient(ports.nativeReceiptOwner,signal),signal);
    current();
    if(!r||r.expires_at_ms<=Date.now()||r.proof_binding_sha256!==c.receipt||
     watchDispatchScopeBinding(r.original)!==scope||r.original.ha_user_hash!==c.owner||r.original.device_id!==c.device||
     r.original.registration_id!==c.old_registration||r.original.apns_token_sha256!==c.old_token||
     r.original.apns_environment!==c.realm||r.original.protected_release_receipt_sha256!==c.release)return null;
    const exact=[c.old_registration,c.scope.installation,c.owner,c.device,c.realm,c.old_token,ports.release.bundle_id,ports.release.bundle_id];
    const row=await boundedWork(ports.db.prepare(`SELECT apns_token_nonce AS nonce FROM registrations WHERE id=? AND
     ha_install_id=? AND ha_user_hash=? AND device_id=? AND apns_environment=? AND apns_token_hash=? AND
     topic=? AND app_bundle_id=? AND client_type='watchos' AND disabled=0 AND invalid=0`).bind(...exact).first<{nonce:string}>(),signal);
    current();
    if(!row||typeof row.nonce!=="string"||!row.nonce||await sha256Hex(row.nonce)!==c.old_nonce)return null;
    return {exact,nonce:row.nonce,grant:r.grant};
   };
   const previous=await observe();
   if(!previous)return "denied";
   let encrypted:Awaited<ReturnType<typeof encryptSecret>>|undefined;
   if(c.action==="rotate"){
    if(typeof replacement!=="string"||!token.test(replacement)||await sha256Hex(replacement)!==c.new_token||
     typeof keyId!=="string"||!/^[A-Za-z0-9+/]{43}=$/.test(keyId)||btoa(atob(keyId))!==keyId||
     !nativeProof?.length)return "denied";
    const transcript=watchRegistrationAppleTranscript(c);
    const key=consumeFirstKeyApple(await createWidgetFirstKeyAppleVerifier(policy)(nativeProof,keyId,transcript,c.expires_ms,signal),transcript,keyId);
    current();
    if(!key)return "denied";
    const apple=parseStrictJson(key.policy_json) as {app_identifier:string;bundle_version:string;launch_validation_category_b64:string};
    if(apple.app_identifier!==policy.app_identifier||apple.bundle_version!==policy.bundle_version||
     apple.launch_validation_category_b64!==policy.launch_validation_category_b64)return "denied";
    encrypted=await encryptSecret(replacement,ports.encryptionKey);
   } else if(replacement!==null||keyId!==null||attestation!==null)return "denied";
   const latest=await observe();
   if(!latest||canonical(latest)!==canonical(previous))return "denied";
   const predicate=`id=? AND ha_install_id=? AND ha_user_hash=? AND device_id=? AND apns_environment=? AND apns_token_hash=?
    AND topic=? AND app_bundle_id=? AND client_type='watchos' AND disabled=0 AND invalid=0 AND apns_token_nonce=?
    AND unixepoch('subsec')*1000 < ? AND EXISTS (SELECT 1 FROM install_tokens WHERE id=? AND ha_install_id=? AND disabled=0)
    AND EXISTS (SELECT 1 FROM watch_lifecycle_issuer WHERE installation=? AND epoch=? AND key_fingerprint=? AND scope='watch-lifecycle' AND active=1)
    AND EXISTS (SELECT 1 FROM watch_lifecycle_preference WHERE installation=? AND receiver=? AND epoch=? AND incarnation=?
     AND revision=? AND operation=? AND body_hash=? AND enabled=1 AND sealed=0 AND retired=0)`;
   const expected=[...latest.exact,latest.nonce,c.expires_ms,c.credential,c.scope.installation,
    c.scope.installation,c.scope.epoch,c.scope.key_fingerprint,c.scope.installation,c.scope.receiver,c.scope.epoch,c.scope.incarnation,
    latest.grant.consent_revision,latest.grant.consent_operation,latest.grant.consent_body_sha256];
   if(c.action==="protect"){
    // The marker is SQL-atomic with exact scoped facts and a sole existing row.
    // No implicit migration, arbitrary realm, duplicate device or re-home.
    const add=ports.db.prepare(`INSERT OR IGNORE INTO protected_watch_registrations
     (installation,device,scope,registration,nonce,token_hash)
     SELECT ha_install_id,device_id,?,id,apns_token_nonce,apns_token_hash FROM registrations WHERE ${predicate}
     AND (SELECT count(*) FROM registrations WHERE ha_install_id=? AND device_id=? AND client_type='watchos')=1
     RETURNING registration`).bind(scope,...expected,c.scope.installation,c.device);
    current();
    fenced=true;
    const added=await boundedWork(add.first(),signal);
    current();
    return added?"committed":"unknown";
   }
   const marked=await boundedWork(ports.db.prepare(`SELECT registration FROM protected_watch_registrations
    WHERE installation=? AND device=? AND scope=? AND registration=? AND nonce=? AND token_hash=?`)
    .bind(c.scope.installation,c.device,scope,c.old_registration,latest.nonce,c.old_token).first(),signal);
   current();
   if(!marked)return "denied";
   fenced=ports.actor.storage.transactionSync(()=>{
    current();
    if(seen()||sql.exec<{rows:number}>(`SELECT count(*) AS rows FROM ${fenceTable} WHERE scope=?`,scope).one().rows>=4096)return false;
    return sql.exec(`INSERT INTO ${fenceTable} VALUES (?,?,?,?,?) RETURNING operation`,
     scope,c.operation,c.old_registration,c.old_token,c.old_nonce).toArray().length===1;
   });
   if(!fenced)return "denied";
   await ports.actor.storage.sync();
   current();
   const newId=encrypted?cryptoRandomId():null;
   const permit=ports.db.prepare(`INSERT INTO protected_watch_registration_permits
    SELECT registration,nonce,?,?,?,? FROM protected_watch_registrations
    WHERE installation=? AND device=? AND scope=? AND registration=? AND nonce=? AND token_hash=?`)
    .bind(c.action,newId,encrypted?.nonce??null,c.new_token,c.scope.installation,c.device,scope,c.old_registration,latest.nonce,c.old_token);
   const scopedPermit="AND EXISTS (SELECT 1 FROM protected_watch_registration_permits WHERE registration=? AND nonce=?)";
   const statement=encrypted?ports.db.prepare(`UPDATE registrations SET id=?, apns_token_hash=?, apns_token=NULL,
    apns_token_ciphertext=?, apns_token_nonce=?, apns_token_key_version=?, updated_at=datetime('now'),
    last_error_code=NULL,last_success_at=NULL WHERE ${predicate} ${scopedPermit} RETURNING id`).bind(newId,c.new_token,
     encrypted.ciphertext,encrypted.nonce,encrypted.keyVersion,...expected,c.old_registration,latest.nonce):
    ports.db.prepare(`DELETE FROM registrations WHERE ${predicate} ${scopedPermit} RETURNING id`).bind(...expected,c.old_registration,latest.nonce);
   const erase=ports.db.prepare("DELETE FROM protected_watch_registration_permits WHERE registration=? AND nonce=?")
    .bind(c.old_registration,latest.nonce);
   current();
   // D1 executes all three statements as one transaction; the permit is
   // never visible to a concurrently submitted legacy statement.
   const [,result]=await boundedWork(ports.db.batch([permit,statement,erase]),signal);
   current();
   return result?.results?.length===1?"committed":"unknown";
  }catch{return fenced?"unknown":"denied";}
 };
}

/** In-process negative fence reader for the exact stable actor. This cannot
 * assert legacy-writer coverage, admit a registration, or enable publication. */
export async function captureSharedWatchRegistrationNegativeFence(actor:DurableObjectState,
 namespace:Pick<DurableObjectNamespace,"idFromName">,scope:WatchDispatchScope,registration:string,tokenHash:string) {
 const binding=watchDispatchScopeBinding(scope),name=await watchRestoreActorName(scope);
 if(!binding||!name||!actor.id.equals(namespace.idFromName(name))||!id.test(registration)||!hex.test(tokenHash))return null;
 const sql=openFence(actor);
 const assertUnfenced=()=>{
  if(sql.exec(`SELECT 1 FROM ${fenceTable} WHERE scope=? AND registration=? AND token_hash=? LIMIT 1`,
   binding,registration,tokenHash).toArray().length)throw Error("watch_registration_fenced");
 };
 try{assertUnfenced();return assertUnfenced;}catch{return null;}
}


/** Redacted poll of an exact already protected row. It neither dereferences an
 * actor from a generic bearer nor authorizes invalidation. The exact private
 * native owner must verify current signed authority and fence the actor first. */
export async function readProtectedWatchInvalidation(db:D1Database,scope:WatchDispatchScope,device:string,
 registration:string,nonce:string,tokenHash:string):Promise<"unprotected"|"current"|"pending"> {
 const binding=watchDispatchScopeBinding(scope);
 if(!binding||!/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(device)||!id.test(registration)||!nonce||!hex.test(tokenHash))return "unprotected";
 const row=await db.prepare(`SELECT pending_invalidation FROM protected_watch_registrations
  WHERE installation=? AND device=? AND scope=? AND registration=? AND nonce=? AND token_hash=?`)
  .bind(scope.installation,device,binding,registration,nonce,tokenHash).first<{pending_invalidation:number}>();
 return !row?"unprotected":row.pending_invalidation===1?"pending":"current";
}

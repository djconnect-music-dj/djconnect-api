import {base64Encode, base64Url, sha256Hex} from "../crypto";
import {findInstallTokenByBearer} from "../repositories/installTokens";
import {bytes, closed, hex, id} from "../surface-push/issuer-wire";
import {canonical, need} from "../surface-push/wire";

const audience = "djconnect-ordinary-alert-consent";
const path = "/v1/push/native/installation/alerts/consent";
const error = "ordinary_alert_consent_unavailable";
const conflict = "ordinary_alert_consent_conflict";
const maxChallengeMs = 5_000;
const nowSQL = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const generation = /^[a-f0-9]{32}$/;
const domain = "DJC-ORDINARY-ALERT-CONSENT-V1";
const toHex = (value:Uint8Array) => Array.from(value,byte=>byte.toString(16).padStart(2,"0")).join("");
const originalFields = ["version","action","operation_id","channel","transport_operation_id","apns_environment",
 "previous","apns_token_sha256","private_reply_readback","ha_install_id","install_credential_id",
 "pairing_generation","device_id","client_type","profile_binding"] as const;
const challengeFields = ["version","audience","operation_id","transport_operation_id","pairing_generation",
 "request_sha256","nonce","deadline_ms"] as const;

interface ReceiptRef {registration_id: string; consent_generation: string}
interface Original {
 version: 1;
 action: "register" | "withdraw";
 operation_id: string;
 channel: "ask_dj" | "dj_moments_v1";
 transport_operation_id: string;
 apns_environment: "sandbox" | "production";
 previous: ReceiptRef | null;
 apns_token_sha256: string | null;
 private_reply_readback: boolean;
 ha_install_id: string;
 install_credential_id: string;
 pairing_generation: string;
 device_id: string;
 client_type: "ios";
 profile_binding: string;
}
interface Challenge {
 version: 1;
 audience: typeof audience;
 operation_id: string;
 transport_operation_id: string;
 pairing_generation: string;
 request_sha256: string;
 nonce: string;
 deadline_ms: number;
}
interface Paired {
 core_public_spki: string;
 original_json: string;
 receipt_json: string;
 evidence_expires_at_ms: number;
 distribution_receipt_sha256: string;
}
interface Recipient {
 id:string; apns_token_hash:string; apns_token_ciphertext:string; apns_token_nonce:string;
 apns_token_key_version:string; ha_user_hash:string;
}
interface Receipt extends ReceiptRef {
 version: 1; state: "registered" | "withdrawn"; operation_id:string; channel:Original["channel"];
 pairing_generation: string;
}
interface ProfileBinding {
 profile_binding:string; registration_id:string; credential_id:string; pair_binding:string;
 pairing_generation:string; core_key_thumbprint:string; apns_environment:string; apns_token_hash:string; ha_user_hash:string;
}

function decodeOriginal(value:unknown): Original {
 closed(value,originalFields);
 need(value.version===1 && (value.action==="register" || value.action==="withdraw")
  && (value.channel==="ask_dj" || value.channel==="dj_moments_v1")
  && (value.apns_environment==="sandbox" || value.apns_environment==="production")
  && value.client_type==="ios" && typeof value.device_id==="string" && /^djconnect-ios-[A-Za-z0-9]{12}$/.test(value.device_id)
  && typeof value.operation_id==="string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value.operation_id));
 for (const field of ["transport_operation_id","ha_install_id","install_credential_id","pairing_generation"] as const) id(value[field]);
 hex(value.profile_binding);
 if (value.previous!==null) {
  closed(value.previous,["registration_id","consent_generation"]);
  id(value.previous.registration_id);
  need(typeof value.previous.consent_generation==="string" && generation.test(value.previous.consent_generation));
 }
 if (value.action==="register") {
  hex(value.apns_token_sha256);
  need(typeof value.private_reply_readback==="boolean" && (value.channel==="ask_dj" || !value.private_reply_readback));
 } else need(value.previous!==null && value.apns_token_sha256===null && value.private_reply_readback===false);
 return Object.freeze({...value,previous:value.previous===null ? null : Object.freeze({...value.previous})}) as unknown as Original;
}

const signedMobileCatalog = 'EXISTS(SELECT 1 FROM ordinary_host_wake_distributions d\n'
 + "WHERE d.signed_receipt_sha256=p.distribution_receipt_sha256 AND d.retired=0 AND d.bundle_id='dev.djconnect.ios'\n"
 + "AND d.team_id='ZEML4LPXH4' AND (d.ios=1 OR d.ipados=1) AND d.apns_environment=json_extract(p.original_json,'$.apns_environment'))";
const pairedWhere = 'p.ha_install_id=? AND p.credential_id=? AND p.credential_hash=? AND p.operation_id=?\n'
 + 'AND p.pairing_generation=? AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.core_public_spki IS NOT NULL\n'
 + 'AND p.evidence_expires_at_ms>'+nowSQL+' AND '+signedMobileCatalog;
const pairedSelect = 'FROM native_paired_transport_originals p JOIN install_tokens t\n'
 + 'ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash AND t.disabled=0\n'
 + 'WHERE '+pairedWhere;
const activePair = 'EXISTS(SELECT 1 '+pairedSelect+' AND p.core_public_spki=? AND p.original_json=? AND p.receipt_json=?\n'
 + 'AND p.evidence_expires_at_ms=? AND p.distribution_receipt_sha256=?)';
const recipientWhere = "ha_install_id=? AND device_id=? AND client_type='ios' AND apns_environment=?\n"
 + "AND topic='dev.djconnect.ios' AND app_bundle_id='dev.djconnect.ios' AND disabled=0 AND invalid=0\n"
 + "AND apns_token IS NULL AND apns_token_ciphertext IS NOT NULL AND apns_token_nonce IS NOT NULL AND apns_token_key_version IS NOT NULL";
const bindingWhere="ha_install_id=? AND device_id=?";
const bindingFields=["profile_binding","registration_id","credential_id","pair_binding","pairing_generation",
 "core_key_thumbprint","apns_environment","apns_token_hash","ha_user_hash"] as const;
const uniqueReceiver="(SELECT count(*) FROM registrations WHERE ha_install_id=? AND device_id=? AND client_type='ios'"
 +" AND disabled=0 AND invalid=0)=1";
const noCompetingPair="NOT EXISTS(SELECT 1 FROM native_paired_transport_originals other JOIN install_tokens t2"
 +" ON t2.id=other.credential_id AND t2.ha_install_id=other.ha_install_id AND t2.token_hash=other.credential_hash AND t2.disabled=0"
 +" WHERE other.ha_install_id=? AND other.retired=0 AND other.receipt_json IS NOT NULL AND other.evidence_expires_at_ms>"+nowSQL
 +" AND json_extract(other.original_json,'$.device_binding')=? AND (other.credential_id<>? OR other.operation_id<>?))";
const scopeSQL = 'ha_install_id=? AND device_id=? AND profile_binding=? AND channel=?';
const latest = 'SELECT registration_id,consent_generation,state FROM ordinary_alert_consent_receipts WHERE '
 + scopeSQL+' ORDER BY sequence DESC LIMIT 1';
const exactChallenge = 'nonce_sha256=? AND credential_id=? AND operation_id=? AND transport_operation_id=? '
 + 'AND pairing_generation=? AND request_sha256=? AND deadline_ms=?';

export function ordinaryAlertConsentSigningBytes(challenge: Challenge, original: Original): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([domain,"POST",path,challenge,original])));
}

/** Source-only broker ledger. An HTTP owner must provide the raw registration
 * token separately and project confirmed choices onto delivery. */
export function createOrdinaryAlertConsentRegistry(db:D1Database, now=Date.now) {
 return createConsentRegistry(db,now,false,()=>true);
}

/** Source-owned composition for the independently bound ordinary iOS recipient. */
export function createBoundOrdinaryAlertConsentRegistry(db:D1Database, current:()=>boolean, now=Date.now) {
 return createConsentRegistry(db,now,true,current);
}

function createConsentRegistry(db:D1Database, now:()=>number, bindProfile:boolean, current:()=>boolean) {
 let last = 0;
 function time(signal:AbortSignal) {
  const at=now();
  need(current() && !signal.aborted && Number.isSafeInteger(at) && at>0 && at>=last,error,403);
  last=at;
  return at;
 }
 async function authorize(bearer:string,original:Original,signal:AbortSignal) {
  time(signal);
  need(/^djci_[A-Za-z0-9_-]{43}$/.test(bearer),error,401);
  const credential=await findInstallTokenByBearer(db,bearer);
  need(credential && credential.id===original.install_credential_id && credential.ha_install_id===original.ha_install_id,error,403);
  const principal=[original.ha_install_id,credential.id,credential.token_hash,original.transport_operation_id,original.pairing_generation];
  const pair=await db.prepare("SELECT p.core_public_spki,p.original_json,p.receipt_json,p.evidence_expires_at_ms,p.distribution_receipt_sha256 "+pairedSelect)
   .bind(...principal).first<Paired>();
  need(pair && time(signal)<pair.evidence_expires_at_ms,error,403);
  const saved=JSON.parse(pair.original_json), receipt=JSON.parse(pair.receipt_json);
  const spki=Uint8Array.from(atob(pair.core_public_spki),char=>char.charCodeAt(0));
  need(spki.byteLength===91 && base64Encode(spki)===pair.core_public_spki,error,403);
  const thumbprint=toHex(new Uint8Array(await crypto.subtle.digest("SHA-256",spki)));
  need(saved.version===1 && saved.client_type==="ios" && saved.operation_id===original.transport_operation_id
   && saved.pairing_generation===original.pairing_generation && saved.apns_environment===original.apns_environment
   && saved.owner_binding===await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-OWNER-V1",original.ha_install_id,original.profile_binding]))
   && saved.device_binding===await sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-DEVICE-V1",original.ha_install_id,"ios",original.device_id]))
   && saved.core_key_thumbprint===thumbprint && receipt.core_key_thumbprint===thumbprint,error,403);
  need(receipt.version===1 && receipt.state==="registered" && receipt.audience==="djconnect-installation-paired-transport"
   && receipt.operation_id===original.transport_operation_id && receipt.pairing_generation===original.pairing_generation
   && receipt.ha_install_id===credential.ha_install_id && receipt.install_credential_id===credential.id
   && receipt.client_type==="ios" && receipt.apns_environment===original.apns_environment
   && receipt.evidence_expires_at_ms===pair.evidence_expires_at_ms,error,403);
  const receiver=[original.ha_install_id,original.device_id];
  const recipientFilter=recipientWhere+(bindProfile ? "" : " AND moment_owner_hash=?");
  const recipientKey=[...receiver,original.apns_environment,...(bindProfile ? [] : [original.profile_binding])];
  const lookup=original.action==="register" ? "apns_token_hash=?" : "id=?";
  const result=await db.prepare("SELECT id,apns_token_hash,apns_token_ciphertext,apns_token_nonce,apns_token_key_version,ha_user_hash "
   +"FROM registrations WHERE "+recipientFilter+" AND "+lookup+" LIMIT 2")
   .bind(...recipientKey,original.apns_token_sha256??original.previous!.registration_id).all<Recipient>();
  const row=result.results.length===1 ? result.results[0] : undefined;
  need(row && typeof row.ha_user_hash==="string" && /^[a-f0-9]{64}$/.test(row.ha_user_hash)
   && time(signal)<pair.evidence_expires_at_ms,error,403);
  let firstBinding:readonly unknown[]|null=null;
  const gates=[activePair,'EXISTS(SELECT 1 FROM registrations WHERE '+recipientFilter
   +' AND id=? AND apns_token_hash=? AND apns_token_ciphertext=? AND apns_token_nonce=? AND apns_token_key_version=? AND ha_user_hash=?)'];
  const opaqueRecipient=[...recipientKey,row.id,row.apns_token_hash,row.apns_token_ciphertext,
   row.apns_token_nonce,row.apns_token_key_version,row.ha_user_hash];
  const values=[...principal,pair.core_public_spki,pair.original_json,pair.receipt_json,pair.evidence_expires_at_ms,
   pair.distribution_receipt_sha256,...opaqueRecipient];
  if (bindProfile) {
   hex(saved.pair_binding);
   const binding:ProfileBinding={profile_binding:original.profile_binding,registration_id:row.id,
    credential_id:credential.id,pair_binding:saved.pair_binding,pairing_generation:original.pairing_generation,
    core_key_thumbprint:thumbprint,apns_environment:original.apns_environment,apns_token_hash:row.apns_token_hash,
    ha_user_hash:row.ha_user_hash};
   const bindingValues=bindingFields.map(field=>binding[field]);
   const current=await db.prepare("SELECT "+bindingFields.join(",")+" FROM ordinary_alert_profile_bindings WHERE "+bindingWhere)
    .bind(...receiver).first<ProfileBinding>();
   if (current) {
    need(bindingFields.every(field=>current[field]===binding[field]),error,403);
    gates.push("EXISTS(SELECT 1 FROM ordinary_alert_profile_bindings WHERE "+bindingWhere
     +" AND "+bindingFields.map(field=>field+"=?").join(" AND ")+")");
    values.push(...receiver,...bindingValues);
   } else {
    need(original.action==="register" && original.previous===null,error,403);
    firstBinding=[...receiver,...bindingValues];
    gates.push("NOT EXISTS(SELECT 1 FROM ordinary_alert_profile_bindings WHERE "+bindingWhere+")");
    values.push(...receiver);
   }
   gates.push(uniqueReceiver,noCompetingPair);
   values.push(...receiver,original.ha_install_id,saved.device_binding,credential.id,original.transport_operation_id);
  }
  const recipientDigest=bindProfile ? await sha256Hex(canonical(["DJC-ORDINARY-ALERT-RECIPIENT-V1",...opaqueRecipient])) : null;
  return {credential,pair,spki,row,scope:[...receiver,original.profile_binding,original.channel],
   exact:gates.join(" AND "),values,firstBinding,recipientDigest};
 }
 async function verified(bearer:string,proof:unknown,signal:AbortSignal) {
  closed(proof,["version","original","challenge","core_signature_b64url"]);
  need(proof.version===1 && typeof proof.core_signature_b64url==="string",error,403);
  const signature=bytes(proof.core_signature_b64url,64) as Uint8Array<ArrayBuffer>;
  const original=decodeOriginal(proof.original);
  closed(proof.challenge,challengeFields);
  const challenge=Object.freeze({...proof.challenge}) as unknown as Challenge;
  const digest=await sha256Hex(canonical(original));
  need(challenge.version===1 && challenge.audience===audience && challenge.request_sha256===digest
    && challenge.operation_id===original.operation_id && challenge.transport_operation_id===original.transport_operation_id
    && challenge.pairing_generation===original.pairing_generation && Number.isSafeInteger(challenge.deadline_ms)
    && challenge.deadline_ms>0,error,403);
  bytes(challenge.nonce,32);
  const auth=await authorize(bearer,original,signal);
  const key=await crypto.subtle.importKey("spki",auth.spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  need(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,
      ordinaryAlertConsentSigningBytes(challenge,original)),error,403);
  const nonceHash=await sha256Hex(challenge.nonce);
  time(signal);
  return {original,challenge,digest,nonceHash,auth};
 }

 return Object.freeze({
  async issue(bearer:string,input:unknown,signal:AbortSignal):Promise<Challenge> {
   const original=decodeOriginal(input);
   const auth=await authorize(bearer,original,signal);
   const nonce=base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
   const nonceHash=await sha256Hex(nonce);
   const request_sha256=await sha256Hex(canonical(original));
   const at=time(signal);
   const deadline_ms=Math.min(at+maxChallengeMs,auth.pair.evidence_expires_at_ms);
   const challengeColumns="nonce_sha256,credential_id,operation_id,transport_operation_id,pairing_generation,request_sha256,deadline_ms";
   const [,,write]=await db.batch([
    db.prepare("DELETE FROM ordinary_alert_consent_challenges WHERE deadline_ms<="+nowSQL),
    db.prepare("DELETE FROM ordinary_alert_consent_receipts AS older WHERE committed_at_ms<="+nowSQL+"-86400000"
     +" AND EXISTS(SELECT 1 FROM ordinary_alert_consent_receipts newer WHERE newer.ha_install_id=older.ha_install_id"
     +" AND newer.device_id=older.device_id AND newer.profile_binding=older.profile_binding"
     +" AND newer.channel=older.channel AND newer.sequence>older.sequence)"),
    db.prepare("INSERT OR IGNORE INTO ordinary_alert_consent_challenges ("+challengeColumns+(bindProfile?",recipient_sha256":"")+") "
     +"SELECT ?,?,?,?,?,?,?"+(bindProfile?",?":"")+" WHERE ?>"+nowSQL+" AND "+auth.exact
     +" AND NOT EXISTS(SELECT 1 FROM ordinary_alert_consent_receipts WHERE credential_id=? AND operation_id=?)"
     +" AND (SELECT count(*) FROM ordinary_alert_consent_challenges)<4096"
     +" AND (SELECT count(*) FROM ordinary_alert_consent_challenges WHERE credential_id=?)<64")
     .bind(nonceHash,auth.credential.id,original.operation_id,original.transport_operation_id,original.pairing_generation,
      request_sha256,deadline_ms,...(bindProfile?[auth.recipientDigest]:[]),deadline_ms,...auth.values,auth.credential.id,
      original.operation_id,auth.credential.id),
   ]);
   need(write.meta.changes===1 && time(signal)<deadline_ms,conflict,409);
   return Object.freeze({version:1,audience,operation_id:original.operation_id,
    transport_operation_id:original.transport_operation_id,pairing_generation:original.pairing_generation,
    request_sha256,nonce,deadline_ms});
  },
  async apply(bearer:string,proof:unknown,ephemeralToken:unknown,signal:AbortSignal):Promise<Receipt> {
   const {original,challenge,digest,nonceHash,auth}=await verified(bearer,proof,signal);
   const registering=original.action==="register";
   if (registering) {
    need(typeof ephemeralToken==="string" && ephemeralToken.length>0 && ephemeralToken.length<=4096
     && /^[!-~]+$/.test(ephemeralToken) && !/[<>]/.test(ephemeralToken)
     && await sha256Hex(ephemeralToken)===auth.row.apns_token_hash,error,403);
   } else need(ephemeralToken===undefined,error,403);
   ephemeralToken=undefined;
   const at=time(signal);
   need(at<challenge.deadline_ms && challenge.deadline_ms<=Math.min(at+maxChallengeMs,auth.pair.evidence_expires_at_ms),error,403);
   const next=registering ? toHex(crypto.getRandomValues(new Uint8Array(16))) : original.previous!.consent_generation;
   const state=registering ? "registered" : "withdrawn";
   const previous=original.previous;
   const previousSQL=previous===null ? 'NOT EXISTS('+latest+')' :
    'EXISTS(SELECT 1 FROM ('+latest+') WHERE registration_id=? AND consent_generation=?'
    +(registering ? ')' : " AND state='registered')");
   const expected=previous===null ? auth.scope : [...auth.scope,previous.registration_id,previous.consent_generation];
   const challengeKey=[nonceHash,auth.credential.id,original.operation_id,original.transport_operation_id,
    original.pairing_generation,digest,challenge.deadline_ms];
   const matchedChallenge=exactChallenge+(bindProfile?" AND recipient_sha256=?":"");
   if (bindProfile) challengeKey.push(auth.recipientDigest!);
   const [created]=await db.batch([
    db.prepare('INSERT OR IGNORE INTO ordinary_alert_consent_receipts (credential_id,operation_id,transport_operation_id,'
     +'pairing_generation,ha_install_id,device_id,profile_binding,apns_environment,channel,request_sha256,nonce_sha256,'
     +'registration_id,consent_generation,state,private_reply_readback,committed_at_ms) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? '
     +'WHERE '+auth.exact+' AND EXISTS(SELECT 1 FROM ordinary_alert_consent_challenges WHERE '
     +matchedChallenge+' AND deadline_ms>'+nowSQL+') AND '+previousSQL)
     .bind(auth.credential.id,original.operation_id,original.transport_operation_id,original.pairing_generation,
      original.ha_install_id,original.device_id,original.profile_binding,original.apns_environment,original.channel,
      digest,nonceHash,auth.row.id,next,state,+original.private_reply_readback,at,
      ...auth.values,...challengeKey,...expected),
    ...(auth.firstBinding ? [db.prepare("INSERT INTO ordinary_alert_profile_bindings (ha_install_id,device_id,"
     +bindingFields.join(",")+") SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM ordinary_alert_consent_receipts"
     +" WHERE credential_id=? AND operation_id=? AND nonce_sha256=?)"
     +" AND NOT EXISTS(SELECT 1 FROM ordinary_alert_profile_bindings WHERE "+bindingWhere+")")
     .bind(...auth.firstBinding,auth.credential.id,original.operation_id,nonceHash,original.ha_install_id,original.device_id)] : []),
    db.prepare("DELETE FROM ordinary_alert_consent_challenges WHERE "+matchedChallenge
     +" AND EXISTS(SELECT 1 FROM ordinary_alert_consent_receipts WHERE credential_id=? AND operation_id=? AND nonce_sha256=?)")
     .bind(...challengeKey,auth.credential.id,original.operation_id,nonceHash),
   ]);
   need(created.meta.changes===1,conflict,409);
   time(signal);
   return {version:1,state,registration_id:auth.row.id,consent_generation:next,channel:original.channel,
    operation_id:original.operation_id,pairing_generation:original.pairing_generation};
  },
  async readback(bearer:string,proof:unknown,signal:AbortSignal):Promise<Receipt> {
   const {original,digest,nonceHash,auth}=await verified(bearer,proof,signal);
   const row=await db.prepare("SELECT registration_id,consent_generation,state FROM ordinary_alert_consent_receipts AS selected "
    +"WHERE credential_id=? AND operation_id=? AND request_sha256=? AND nonce_sha256=? AND registration_id=? AND "
    +auth.exact
    +" AND NOT EXISTS(SELECT 1 FROM ordinary_alert_consent_receipts newer WHERE newer.ha_install_id=selected.ha_install_id"
    +" AND newer.device_id=selected.device_id AND newer.profile_binding=selected.profile_binding"
    +" AND newer.channel=selected.channel AND newer.sequence>selected.sequence)")
    .bind(auth.credential.id,original.operation_id,digest,nonceHash,auth.row.id,...auth.values)
    .first<ReceiptRef & Pick<Receipt,"state">>();
   need(row && time(signal)<auth.pair.evidence_expires_at_ms,error,403);
   return {version:1,...row,channel:original.channel,operation_id:original.operation_id,pairing_generation:original.pairing_generation};
  },
 });
}

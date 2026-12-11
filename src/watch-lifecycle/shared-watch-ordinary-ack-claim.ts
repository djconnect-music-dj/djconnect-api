/** Unmounted private staging. Observes the same committed ordinary write and
 * reserves one exact witness; does not initialize, enroll, grant, or send. */
import {sha256Hex} from "../crypto";
import {canonical} from "../surface-push/wire";
import {boundedWork} from "../watch-moment/service";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {compareAndSanitizeWatchAck,readExactWatchAckRow,sameWrite,wall} from "./shared-watch-ordinary-ack-row";

const id=/^[A-Za-z0-9._~-]{1,160}$/;
const digest=/^[a-f0-9]{64}$/;
const uuid4=/^[0-9a-f]{8}-[0-9a-f]{4}-4[a-f0-9]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export type ClaimIntent = Readonly<{operation:string;receipt:string}>;
export interface VerifiedWatchAckHostWitness extends ClaimIntent {
 readonly receiptSha256:string;
 readonly nonceSha256:string;
 readonly scope:WatchDispatchScope;
 readonly ownerHash:string;
 readonly deviceId:string;
 readonly credentialId:string;
 readonly machineGeneration:number;
 readonly corePair:Readonly<{pair_binding:string;pair_generation:string;profile_binding:string}>;
 readonly issuedMs:number;
 readonly submitBeforeMs:number;
 assertCurrent():void;
}
export interface WatchAckClaimPorts {
 readonly actor:DurableObjectState;
 readonly namespace:Pick<DurableObjectNamespace,"idFromName">;
 readonly db:D1Database;
 /** Independently verify the fresh signed host/pairing witness against its
  * current enrolled issuer. Never build this from a D1 row or ordinary ACK. */
 verifyHostWitness(opaque:unknown,intent:ClaimIntent,signal:AbortSignal):Promise<VerifiedWatchAckHostWitness|null>;
}
function check(fn:()=>void) {
 const result:unknown=fn();
 if(result===undefined)return;
 if(result instanceof Promise)void result.catch(()=>{});
 throw Error("watch_pending_host_not_current");
}

/** Output only status, not a recipient, lease, or subsequent admission proof.
 * Ordinary writes remain legal and make any retained staging record stale;
 * later conditional role persistence will need its own exact same-write CAS. */
export function createWatchOrdinaryAckClaim(ports?:Readonly<WatchAckClaimPorts>) {
 return async(intent:ClaimIntent,opaque:unknown,caller:AbortSignal):Promise<"staged_non_delivery"|"denied"|"outcome_unknown">=>{
  if(!ports||typeof intent?.operation!=="string"||!id.test(intent.operation)||
   typeof intent.receipt!=="string"||!id.test(intent.receipt))return "denied";
  let attempted=false;
  try {
   const started=Date.now(),signal=AbortSignal.any([caller,AbortSignal.timeout(8_000)]);
   const expected=Object.freeze({operation:intent.operation,receipt:intent.receipt});
   const raw=await boundedWork(ports.verifyHostWitness(opaque,expected,signal),signal);
   if(!raw||raw.operation!==expected.operation||raw.receipt!==expected.receipt||!digest.test(raw.receiptSha256)||!digest.test(raw.nonceSha256)||
    !watchDispatchScopeBinding(raw.scope)||!digest.test(raw.ownerHash)||!/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(raw.deviceId)||
    !id.test(raw.credentialId)||!Number.isSafeInteger(raw.machineGeneration)||raw.machineGeneration<1||
    !digest.test(raw.corePair?.pair_binding)||!uuid4.test(raw.corePair?.pair_generation)||
    !/^[a-f0-9]{32}$/.test(raw.corePair?.profile_binding)||
    !Number.isSafeInteger(raw.issuedMs)||raw.issuedMs<=0||raw.issuedMs>started||
    !Number.isSafeInteger(raw.submitBeforeMs)||raw.submitBeforeMs<=started||raw.submitBeforeMs-raw.issuedMs>30_000)return "denied";
   const h=Object.freeze({...raw,scope:Object.freeze({...raw.scope}),corePair:Object.freeze({...raw.corePair}),
    assertCurrent:raw.assertCurrent.bind(raw)});
   const name=await watchRestoreActorName(h.scope);
   if(!name||!ports.actor.id.equals(ports.namespace.idFromName(name)))return "denied";
   const current=()=>{
    signal.throwIfAborted();
    const t=Date.now();
    if(t<started||t>=h.submitBeforeMs)throw Error("watch_pending_host_not_current");
    check(h.assertCurrent);
   };
   current();
   const row=await readExactWatchAckRow(ports.db,{operation:h.receipt,installation:h.scope.installation,
    ownerHash:h.ownerHash,deviceId:h.deviceId,credentialId:h.credentialId},signal);
   current();
   if(!row||h.issuedMs<row.issued_ms)return "denied";
   const checked=await compareAndSanitizeWatchAck(row);
   if(!checked||checked.receiptDigest!==h.receiptSha256||row.nonce_sha256!==h.nonceSha256)return "denied";
   const receiptDigest=checked.receiptDigest,nonce=row.write_nonce;
   const expires=Math.min(row.expires_ms,h.submitBeforeMs);
   const claimSha=await sha256Hex(canonical(["DJC-WATCH-ORDINARY-ACK-CLAIM-V1",h.operation,receiptDigest,
    h.scope,h.corePair,h.machineGeneration,expires]));
   current();
   const sql=ports.actor.storage.sql;
   sql.exec(`CREATE TABLE IF NOT EXISTS watch_ordinary_ack_actor_claim_v1
    (operation TEXT PRIMARY KEY NOT NULL,receipt TEXT UNIQUE NOT NULL,claim_sha256 TEXT UNIQUE NOT NULL,
     state TEXT NOT NULL CHECK(state IN ('reserved','committed','denied')))`);
   const reserved=ports.actor.storage.transactionSync(()=>{
    current();
    return sql.exec(`INSERT OR IGNORE INTO watch_ordinary_ack_actor_claim_v1 VALUES (?,?,?,'reserved') RETURNING operation`,
     h.operation,h.receipt,claimSha).toArray().length===1;
   });
   if(!reserved)return "denied";
   await ports.actor.storage.sync();
   current();
   // This is the one actual D1 CAS. The nonce never leaves the private
   // prepare/bind scope. No later scope can rely on a separately polled fact.
   attempted=true;
   const wrote=await boundedWork(ports.db.prepare(`INSERT OR IGNORE INTO watch_ordinary_ack_claims_v1
    (operation,receipt_operation,claim_sha256,expires_ms)
    SELECT ?,a.operation,?,?
    FROM watch_ordinary_ack_receipts_v1 a JOIN registrations r ON r.id=a.registration
    WHERE a.operation=? AND a.registration=? AND a.installation=? AND a.owner_hash=? AND a.device=? AND a.credential=?
    AND a.topic=? AND a.token_sha256=? AND a.nonce_sha256=? AND a.issued_ms=? AND a.expires_ms=?
    AND r.apns_token_nonce=? AND ${wall}<? AND ${sameWrite}
    RETURNING operation`).bind(h.operation,claimSha,expires,row.operation,
     row.registration,row.installation,row.owner_hash,row.device,row.credential,row.topic,row.token_sha256,row.nonce_sha256,
     row.issued_ms,row.expires_ms,nonce,expires).first<{operation:string}>(),signal);
   current();
   const completed=ports.actor.storage.transactionSync(()=>{
    current();
    return sql.exec(`UPDATE watch_ordinary_ack_actor_claim_v1 SET state=?
     WHERE operation=? AND receipt=? AND claim_sha256=? AND state='reserved' RETURNING operation`,
     wrote?.operation===h.operation?"committed":"denied",h.operation,h.receipt,claimSha).toArray().length===1;
   });
   await ports.actor.storage.sync();
   current();
   if(!completed)return "outcome_unknown";
   return wrote?.operation===h.operation?"staged_non_delivery":"denied";
  }catch{return attempted?"outcome_unknown":"denied";}
 };
}

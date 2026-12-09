import {watchDispatchScopeBinding,type WatchDispatchScope} from "./dispatch-identity";
import {WatchRestoreAuthority,type WatchPreferenceState} from "./restore-authority";

export type ConfirmWatchPreferenceAcceptance=(scope:WatchDispatchScope,observed:WatchPreferenceState,actorNow:()=>number)=>boolean;
export interface WatchPreferenceAcceptance {
 readonly version:1;
 readonly accepted_at_ms:number;
}

/** Only the signed owner transition uses this after exact, current D1 CAS
 * readback. The timestamp is the conservative actor acceptance boundary, not
 * the exact wall-clock instant of a separate D1 commit. The same SQLite
 * transaction commits both the versioned acceptance and restore state. */
export function createWatchPreferenceAcceptanceOwner(storage:DurableObjectStorage):ConfirmWatchPreferenceAcceptance {
 const restore=new WatchRestoreAuthority(storage);
 return (scope,observed,actorNow)=>storage.transactionSync(()=>{
  const binding=watchDispatchScopeBinding(scope),sql=storage.sql;
  if(binding===null||observed.revision===0||restore.classifyObservation(scope,observed)!=="pending")return false;
  sql.exec(`CREATE TABLE IF NOT EXISTS watch_restore_acceptance_v1 (
   id INTEGER PRIMARY KEY CHECK(id=1),scope TEXT NOT NULL,confirmed TEXT NOT NULL,
   accepted_at_ms INTEGER NOT NULL CHECK(accepted_at_ms>0))`);
  const latest=sql.exec<{accepted_at_ms:number}>(`SELECT accepted_at_ms FROM watch_restore_acceptance_v1 WHERE id=1`).toArray()[0];
  const at=actorNow();
  if(!Number.isSafeInteger(at)||at<1||latest&&(!Number.isSafeInteger(latest.accepted_at_ms)||at<=latest.accepted_at_ms))return false;
  if(!restore.confirm(scope,observed))return false;
  const recorded=sql.exec(`INSERT INTO watch_restore_acceptance_v1
   SELECT 1,scope,confirmed,? FROM watch_restore_authority WHERE id=1 AND scope=? AND pending IS NULL
   ON CONFLICT(id) DO UPDATE SET scope=excluded.scope,confirmed=excluded.confirmed,accepted_at_ms=excluded.accepted_at_ms
   RETURNING id`,at,binding).toArray().length===1;
  if(!recorded)throw new Error("Watch preference acceptance not retained");
  return true;
 });
}

/** Read only: a legacy confirmation, pending transition, restored stale
 * observation or older actor can neither invent nor reopen acceptance time. */
export function readWatchPreferenceAcceptance(storage:DurableObjectStorage,scope:WatchDispatchScope,
 observed:WatchPreferenceState):WatchPreferenceAcceptance|null {
 const binding=watchDispatchScopeBinding(scope);
 if(binding===null||observed.enabled!==1||observed.sealed!==0||!Number.isSafeInteger(observed.revision)||observed.revision<1||
  typeof observed.operation!=="string"||!/^[A-Za-z0-9._~-]{1,160}$/.test(observed.operation)||
  typeof observed.body_hash!=="string"||!/^[a-f0-9]{64}$/.test(observed.body_hash))return null;
 const state=JSON.stringify([observed.revision,observed.operation,observed.body_hash,observed.enabled,observed.sealed]);
 try {
  const row=storage.sql.exec<{accepted_at_ms:number}>(`SELECT a.accepted_at_ms
   FROM watch_restore_acceptance_v1 a JOIN watch_restore_authority r ON r.id=a.id
   WHERE a.id=1 AND r.pending IS NULL AND a.scope=r.scope AND a.confirmed=r.confirmed
   AND a.scope=? AND a.confirmed=?`,binding,state).toArray()[0];
  return row&&Number.isSafeInteger(row.accepted_at_ms)&&row.accepted_at_ms>0?
   Object.freeze({version:1,accepted_at_ms:row.accepted_at_ms}):null;
 }catch{return null;}
}

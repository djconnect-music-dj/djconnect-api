import {DurableObject} from "cloudflare:workers";
import type {WatchBrokerReplay} from "./shared-watch-machine-broker";
const digest=/^[a-f0-9]{64}$/;
const actorName=(scope:string)=>"djc-watch-machine-broker-replay-v1:"+scope;
const capacity=256;
interface ReplayRpc extends Rpc.DurableObjectBranded {
 reserve(scope:string,replay:string,expiresAtMs:number):Promise<boolean>;
}
type Env={WATCH_MACHINE_BROKER_REPLAY?:DurableObjectNamespace<ReplayRpc>};

/** Broker-scoped durable one-use quota, kept separate from authority's APNs ledger;
 * expiry or a failed forward never removes the spent proof early. */
export function reserveWatchBrokerProof(storage:Pick<DurableObjectStorage,"sql"|"transactionSync">,
 scope:string,replay:string,expiresAtMs:number,now=Date.now()):boolean {
 if(!digest.test(scope)||!digest.test(replay)||!Number.isSafeInteger(now)||now<1||
  !Number.isSafeInteger(expiresAtMs)||expiresAtMs<=now||expiresAtMs-now>30_000)return false;
 return storage.transactionSync(()=>{
  const sql=storage.sql;
  sql.exec("CREATE TABLE IF NOT EXISTS watch_broker_clock (slot INTEGER PRIMARY KEY CHECK(slot=1), floor_ms INTEGER NOT NULL)");
  sql.exec("INSERT OR IGNORE INTO watch_broker_clock VALUES(1,?)",now);
  const floor=sql.exec<{floor_ms:number}>("SELECT floor_ms FROM watch_broker_clock WHERE slot=1").one().floor_ms;
  if(now<floor)return false;
  sql.exec("UPDATE watch_broker_clock SET floor_ms=? WHERE slot=1",now);
  sql.exec("CREATE TABLE IF NOT EXISTS watch_broker_claims (scope TEXT NOT NULL, replay TEXT PRIMARY KEY, expires_ms INTEGER NOT NULL)");
  sql.exec("DELETE FROM watch_broker_claims WHERE expires_ms<=?",now);
  return sql.exec<{replay:string}>(`INSERT OR IGNORE INTO watch_broker_claims(scope,replay,expires_ms)
   SELECT ?,?,? WHERE (SELECT count(*) FROM watch_broker_claims WHERE scope=?) < ? RETURNING replay`,
  scope,replay,expiresAtMs,scope,capacity).toArray().length===1;
 });
}

export class WatchMachineBrokerReplayActor extends DurableObject<Env> {
 override async fetch(){return new Response(null,{status:404,headers:{"cache-control":"no-store"}});}
 async reserve(scope:string,replay:string,expiresAtMs:number) {
  try {
   const ns=this.env.WATCH_MACHINE_BROKER_REPLAY;
   if(!ns||typeof scope!=="string"||!digest.test(scope)||!this.ctx.id.equals(ns.idFromName(actorName(scope))))return false;
   return reserveWatchBrokerProof(this.ctx.storage,scope,replay,expiresAtMs);
  }catch{return false;}
 }
}

export function createWatchBrokerReplayBinding(ns?:DurableObjectNamespace<ReplayRpc>):WatchBrokerReplay|null {
 if(!ns)return null;
 return Object.freeze({async claim(scope:string,replay:string,expiresAtMs:number,signal:AbortSignal){
  signal.throwIfAborted();
  if(!digest.test(scope)||!digest.test(replay))return false;
  const accepted=await ns.get(ns.idFromName(actorName(scope))).reserve(scope,replay,expiresAtMs);
  signal.throwIfAborted();
  return accepted===true;
 }});
}

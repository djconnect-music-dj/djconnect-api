import { isInvalidTokenReason, type Fetcher } from "../apns";
import { cryptoRandomId, sha256Hex } from "../crypto";
import { parseStrictJson } from "../surface-push/wire";
import { boundedWork, momentAlertTopics } from "../watch-moment/service";
import { watchDispatchScopeBinding, watchRestoreActorName, type WatchDispatchScope } from "./dispatch-identity";

const digest=/^[a-f0-9]{64}$/;
const safeId=/^[A-Za-z0-9._~-]{1,160}$/;
const denied=()=>Error("watch_provider_order_unavailable");
const limit=4096;
interface ProviderCoordinates {
 scope: WatchDispatchScope;
 registration: string;
 tokenSha256: string;
 nonceSha256: string;
 realm: "sandbox"|"production";
}

function syncCurrent(check:()=>void) {
 const result:unknown=check();
 if(result===undefined)return;
 if(result instanceof Promise)void result.catch(()=>{});
 throw denied();
}

async function observeProvider(response:Response,signal:AbortSignal):Promise<"negative"|"complete"|"unknown"> {
 if(response.status===410)return "negative";
 if(response.status===200)return "complete";
 if(response.status<400||response.status>599||!response.body)return "unknown";
 const branch=response.clone().body;
 if(!branch)return "unknown";
 const reader=branch.getReader();
 const body=new Uint8Array(4096);
 let filled=0;
 try {
  for (;;) {
   const item=await boundedWork(reader.read(),signal);
   if(item.done)break;
   if(item.value.length+filled>body.length)return "unknown";
   body.set(item.value,filled);filled+=item.value.length;
  }
  const value=parseStrictJson(new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(body.subarray(0,filled))) as {reason?:unknown};
  if(!value||typeof value.reason!=="string"||!/^[A-Za-z][A-Za-z0-9]{1,79}$/.test(value.reason))return "unknown";
  return isInvalidTokenReason(response.status,value.reason)?"negative":"complete";
 } catch {return "unknown";}
 finally {void reader.cancel().catch(()=>{});}
}

/** Additive same-owner order for the actual protected APNs transport. This is
 * not proof that legacy deployments lack independent APNs egress. The trusted
 * publication composition must separately prove exclusive native egress. */
export async function openSharedWatchProviderOrder(actor:DurableObjectState,
 namespace:Pick<DurableObjectNamespace,"idFromName">,input:ProviderCoordinates) {
 const scope=watchDispatchScopeBinding(input.scope), name=await watchRestoreActorName(input.scope);
 if(!scope||!name||!actor.id.equals(namespace.idFromName(name))||!safeId.test(input.registration)||
  !digest.test(input.tokenSha256)||!digest.test(input.nonceSha256)||(input.realm!=="sandbox"&&input.realm!=="production"))return null;
 const {registration,tokenSha256,nonceSha256,realm}=Object.freeze({...input});
 const key=[scope,registration,tokenSha256,nonceSha256,realm] as const;
 const sql=actor.storage.sql;
 sql.exec(`CREATE TABLE IF NOT EXISTS shared_watch_provider_order_v1(
  scope TEXT NOT NULL,registration TEXT NOT NULL,token_hash TEXT NOT NULL,nonce_hash TEXT NOT NULL,realm TEXT NOT NULL,
  attempt TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('awaiting','negative')),
  PRIMARY KEY(scope,registration,token_hash,nonce_hash,realm))`);
 const coordinates="scope=? AND registration=? AND token_hash=? AND nonce_hash=? AND realm=?";
 const read=()=>sql.exec<{attempt:string;state:string}>(`SELECT attempt,state FROM shared_watch_provider_order_v1 WHERE ${coordinates}`,...key).toArray()[0];
 const assertUnblocked=()=>{if(read())throw denied();};
 return Object.freeze({
  assertUnblocked,
  wrap(provider:Fetcher,assertCurrent:()=>void):Fetcher {
   return async (url,inputInit)=>{
    const address=new URL(url instanceof Request?url.url:String(url));
    const expected=realm==="production"?"https://api.push.apple.com":"https://api.sandbox.push.apple.com";
    const token=address.pathname.slice("/3/device/".length);
    const headers=new Headers(inputInit?.headers);
    if(address.origin!==expected||address.search||address.hash||address.username||address.password||
      !address.pathname.startsWith("/3/device/")||!/^(?:[a-fA-F0-9]{2}){16,2048}$/.test(token)||
      inputInit?.method!=="POST"||inputInit.redirect!=="manual"||
      headers.get("apns-topic")!==momentAlertTopics.watchos||headers.get("apns-push-type")!=="alert"||
      await sha256Hex(token)!==tokenSha256)throw denied();
    const signal=inputInit.signal;
    if(!signal)throw denied();
    signal.throwIfAborted();
    const attempt=cryptoRandomId();
    const reserved=actor.storage.transactionSync(()=>{
     syncCurrent(assertCurrent);
     if(read()||sql.exec<{n:number}>("SELECT count(*) n FROM shared_watch_provider_order_v1").one().n>=limit)return false;
     return sql.exec("INSERT INTO shared_watch_provider_order_v1 VALUES (?,?,?,?,?,?,'awaiting') RETURNING attempt",...key,attempt)
      .toArray().length===1;
    });
    if(!reserved)throw denied();
    // Never enter APNs with a reservation that could disappear after restart.
    await actor.storage.sync();
    try {
     signal.throwIfAborted();
     syncCurrent(assertCurrent);
     if(read()?.attempt!==attempt)throw denied();
    } catch (error) {
     sql.exec(`DELETE FROM shared_watch_provider_order_v1 WHERE ${coordinates} AND attempt=? AND state='awaiting'`,...key,attempt);
     throw error; // No provider invocation has occurred.
    }
    const response=await provider(url,inputInit); // No await or actor interleave between final gate and fetch.
    const result=await observeProvider(response,signal);
    if(result==="unknown")throw denied(); // Crash, bad response or unknown stays durably fenced.
    if(result==="negative"){
     // Owner's own exact result can retire this row even if positive admission
     // was withdrawn while APNs was in flight. Cannot create new authority.
     sql.exec(`UPDATE shared_watch_provider_order_v1 SET state='negative' WHERE ${coordinates} AND attempt=? AND state='awaiting'`,...key,attempt);
    }else{
     sql.exec(`DELETE FROM shared_watch_provider_order_v1 WHERE ${coordinates} AND attempt=? AND state='awaiting'`,...key,attempt);
    }
    await actor.storage.sync();
    return response;
   };
  },
 });
}

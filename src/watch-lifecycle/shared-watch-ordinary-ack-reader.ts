/** Unmounted read-only port for the independent Core signer. A receipt is
 * evidence of one fresh ordinary no-role write, never an admission or permit. */
import {boundedWork} from "../watch-moment/service";
import {watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {compareAndSanitizeWatchAck,readExactWatchAckRow,type Receipt} from "./shared-watch-ordinary-ack-row";

const purpose="core_fresh_watch_ordinary_ack_reader_v1";
const id=/^[A-Za-z0-9._~-]{1,160}$/;
const digest=/^[a-f0-9]{64}$/;
type ReaderIntent = Readonly<{operation:string}>;
interface AuthorizedReceiptRead extends ReaderIntent {
 readonly purpose:typeof purpose;
 readonly scope:WatchDispatchScope;
 readonly registrationId:string;
 readonly tokenSha256:string;
 readonly ownerHash:string;
 readonly deviceId:string;
 readonly credentialId:string;
 readonly expiresMs:number;
 /** Read the independently selected enrolled reader/pair/epoch and revoke
  * fence in this actor. A Promise or a D1 poll may not implement this. */
 assertCurrent():void;
}
interface WatchAckReadPorts {
 readonly actor:DurableObjectState;
 readonly namespace:Pick<DurableObjectNamespace,"idFromName">;
 readonly db:D1Database;
 /** Protected transport authentication plus independent current reader
  * and pairing selection. Never derive from the requested receipt row. */
 verifyReader(opaque:unknown,intent:ReaderIntent,signal:AbortSignal):Promise<AuthorizedReceiptRead|null>;
}
const matches=(pattern:RegExp,value:unknown):value is string=>typeof value==="string"&&pattern.test(value);

export function createWatchOrdinaryAckReader(ports?:Readonly<WatchAckReadPorts>) {
 return async(intent:ReaderIntent,opaque:unknown,caller:AbortSignal):Promise<Readonly<[Readonly<Receipt>,string]>|null>=>{
  if(!ports||!matches(id,intent?.operation))return null;
  try {
   const started=Date.now(),signal=AbortSignal.any([caller,AbortSignal.timeout(6_000)]);
   const expected=Object.freeze({operation:intent.operation});
   const raw=await boundedWork(ports.verifyReader(opaque,expected,signal),signal);
   if(!raw||raw.purpose!==purpose||raw.operation!==expected.operation||
    !matches(id,raw.registrationId)||!matches(digest,raw.tokenSha256)||!matches(digest,raw.ownerHash)||
    !matches(/^djconnect-watchos-[A-Za-z0-9]{12}$/,raw.deviceId)||!matches(id,raw.credentialId)||
    !Number.isSafeInteger(raw.expiresMs)||raw.expiresMs<=started||raw.expiresMs-started>30_000)return null;
   const auth=Object.freeze({...raw,scope:Object.freeze({...raw.scope}),assertCurrent:raw.assertCurrent.bind(raw)});
   const name=await watchRestoreActorName(auth.scope);
   if(!name||!ports.actor.id.equals(ports.namespace.idFromName(name)))return null;
   const current=()=>{
    signal.throwIfAborted();
    const now=Date.now();
    if(now<started||now>=auth.expiresMs)throw Error("watch_pending_reader_expired");
    const result:unknown=auth.assertCurrent();
    if(result===undefined)return;
    if(result instanceof Promise)void result.catch(()=>{});
    throw Error("watch_pending_reader_not_current");
   };
   current();
   const row=await readExactWatchAckRow(ports.db,{operation:auth.operation,installation:auth.scope.installation,
    ownerHash:auth.ownerHash,deviceId:auth.deviceId,credentialId:auth.credentialId},signal,auth);
   current();
   if(!row)return null;
   const checked=await compareAndSanitizeWatchAck(row);
   current();
   if(!checked||Date.now()>=row.expires_ms)return null;
   return Object.freeze([checked.receipt,checked.receiptDigest] as const);
  }catch{return null;}
 };
}

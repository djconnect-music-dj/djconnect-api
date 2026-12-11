/** Separate project bridge; never a public API route or substitute for Watch RPC authority. */
import {createWatchAccessKeyResolver} from "./access-jwks";
import {canonical,parseStrictJson} from "../surface-push/wire";

export const watchMachinePath="/v1/watch/moments/machine";
export const watchMachineEnrollmentActions=["pre_key_scope","native_challenge","native_register","native_status"] as const;
export const watchMachinePublicationActions=["publication_challenge","publication_dispatch"] as const;
type EnrollmentAction=typeof watchMachineEnrollmentActions[number];
type PublicationAction=typeof watchMachinePublicationActions[number];
export type WatchMachineAction=EnrollmentAction|PublicationAction|"owner_snapshot";
type Action=WatchMachineAction;
export type WatchMachineEnvelope=Readonly<{version:1;action:Action;proof:string;wire:string}>;
export interface WatchMachineRpc {
 watchEnrollment(proof:string,action:EnrollmentAction,body:string):Promise<Response>;
 watchPublication(proof:string,action:PublicationAction,body:string):Promise<Response>;
 watchOwnerSnapshot(proof:string,body:string):Promise<Response>;
}
/** This identity is one project bridge behind Access, NOT an installation owner or a
 * shared credential shipped to HAs. The named RPC independently verifies those proofs. */
interface ReviewedMachineAccess {
 endpoint:string;
 issuer:string;
 audience:string;
 bridgeServiceIdentity:string;
 resolveVerificationKey?:ReturnType<typeof createWatchAccessKeyResolver>;
}
const headers={"cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer"};
const closed=()=>new Response(null,{status:404,headers});
const denied=()=>Response.json({error:"watch_machine_unavailable"},{status:403,headers});
const unknown=()=>Response.json({error:"watch_machine_outcome_unknown"},{status:503,headers});
const decoder=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
const encoder=new TextEncoder();
const limits=Object.freeze({owner_snapshot:256,pre_key_scope:16_384,native_challenge:16_384,native_register:16_384,
 native_status:16_384,publication_challenge:4_096,publication_dispatch:4_096});
const envelopeLimit=36_864,responseLimit=32_768;
function b64(segment:string) {
 if(!/^[A-Za-z0-9_-]+$/.test(segment))throw Error("bad_segment");
 const bytes=atob(segment.replaceAll("-","+").replaceAll("_","/"));
 if(btoa(bytes).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")!==segment)throw Error("bad_segment");
 return Uint8Array.from(bytes,c=>c.charCodeAt(0));
}
function object(text:string):Record<string,unknown> {
 const result=parseStrictJson(text);
 if(!result||typeof result!=="object"||Array.isArray(result))throw Error("bad_object");
 return result as Record<string,unknown>;
}
function canonicalActionWire(action:Action,wire:string) {
 const value=parseStrictJson(wire);
 if(canonical(value)!==wire)return false;
 if(action==="native_challenge")return value===null;
 if(action==="pre_key_scope")return typeof value==="string"&&value.length===43&&b64(value).byteLength===32;
 return !!value&&typeof value==="object"&&!Array.isArray(value);
}
function bounded<T>(work:Promise<T>,signal:AbortSignal):Promise<T> {
 if(signal.aborted){void work.catch(()=>{});return Promise.reject(signal.reason);}
 return new Promise((resolve,reject)=>{
  const abort=()=>reject(signal.reason);
  signal.addEventListener("abort",abort,{once:true});
  void work.then(resolve,reject).finally(()=>signal.removeEventListener("abort",abort));
 });
}
async function readBounded(input:Request|Response,limit:number,signal:AbortSignal) {
 const length=input.headers.get("content-length");
 if(length!==null&&(!/^[1-9][0-9]{0,5}$/.test(length)||Number(length)>limit))throw Error("bad_length");
 const reader=input.body?.getReader();
 if(!reader)throw Error("no_body");
 const buffer=new Uint8Array(limit);
 let total=0;
 try{
  for(;;){
   signal.throwIfAborted();
   const {done,value}=await bounded(reader.read(),signal);
   if(done)break;
   if(value.byteLength>limit-total)throw Error("bad_length");
   buffer.set(value,total);total+=value.byteLength;
  }
 }finally{void reader.cancel().catch(()=>{});}
 if(total===0||(length!==null&&total!==Number(length)))throw Error("bad_length");
 return buffer.slice(0,total);
}
const isJSON=(h:Headers)=>/^application\/json(?:;\s*charset=utf-8)?$/i.test(h.get("content-type")??"");
/** Shared strict Core/edge wire decoder. Returns original body bytes for the project broker. */
export function validWatchMachineActionWire(action:unknown,wire:unknown): boolean {
 if(typeof action!=="string"||!Object.hasOwn(limits,action)||typeof wire!=="string")return false;
 const limit=limits[action as Action];
 if(wire.length>limit||encoder.encode(wire).byteLength>limit)return false;
 try{return canonicalActionWire(action as Action,wire);}catch{return false;}
}
export async function readWatchMachineEnvelope(request:Request,signal:AbortSignal) {
 const raw=await readBounded(request,envelopeLimit,signal);
 const input=object(decoder.decode(raw));
 const {action,proof,wire}=input;
 if(Object.keys(input).sort().join()!=="action,proof,version,wire"||input.version!==1||
  typeof proof!=="string"||proof.length>4096||
  !/^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{86}$/.test(proof)||!validWatchMachineActionWire(action,wire))throw Error("bad_envelope");
 return {raw,envelope:Object.freeze({version:1,action:action as Action,proof,wire}) as WatchMachineEnvelope};
}

export async function readWatchMachineResult(result:Response,signal:AbortSignal) {
 if(result.redirected||result.headers.has("location")||result.headers.has("content-encoding"))return unknown();
 if(result.status===403)return denied();
 if(result.status!==200&&result.status!==202)return unknown();
 if(!isJSON(result.headers))return unknown();
 const raw=await readBounded(result,responseLimit,signal);
 object(decoder.decode(raw));
 return new Response(raw,{status:result.status,headers:{...headers,"content-type":"application/json"}});
}
export function watchMachineInputContentType(headers:Headers){return isJSON(headers);}

async function verified(token:string,policy:ReviewedMachineAccess,resolve:ReturnType<typeof createWatchAccessKeyResolver>,signal:AbortSignal) {
 if(token.length>8192)return null;
 const parts=token.split(".");
 if(parts.length!==3)return null;
 const [header,payload,signature]=parts;
 const h=object(decoder.decode(b64(header)));
 const c=object(decoder.decode(b64(payload)));
 const {iat,exp,nbf}=c;
 if(h.alg!=="RS256"||typeof h.kid!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(h.kid)||
  Object.keys(h).some(k=>!["alg","kid","typ"].includes(k))||(h.typ!==undefined&&h.typ!=="JWT")||
  c.iss!==policy.issuer||!Array.isArray(c.aud)||c.aud.length!==1||c.aud[0]!==policy.audience||
  c.common_name!==policy.bridgeServiceIdentity||c.type!=="app"||c.sub!==""||
  typeof iat!=="number"||typeof exp!=="number"||!Number.isSafeInteger(iat)||!Number.isSafeInteger(exp)||iat<1||exp<=iat||
  (nbf!==undefined&&(typeof nbf!=="number"||!Number.isSafeInteger(nbf)||nbf<1||nbf>=exp)))return null;
 const jwtDeadline=Math.min(exp,iat+30),earliest=Math.max(iat,typeof nbf==="number"?nbf:iat);
 const current=()=>{
  const seconds=Math.floor(Date.now()/1000);
  return !signal.aborted&&seconds>=earliest&&seconds<jwtDeadline;
 };
 if(!current())return null;
 const key=await bounded(resolve(h.kid,signal),signal);
 const algorithm=key?.algorithm as {name:string;hash?:{name:string};modulusLength?:number}|undefined;
 if(!key||key.type!=="public"||algorithm?.name!=="RSASSA-PKCS1-v1_5"||algorithm.hash?.name!=="SHA-256"||
  !Number.isSafeInteger(algorithm.modulusLength)||(algorithm.modulusLength??0)<2048||
  !await bounded(crypto.subtle.verify(
   "RSASSA-PKCS1-v1_5",key,b64(signature),encoder.encode(header+"."+payload)),signal)||!current())return null;
 return current;
}
export function createSharedWatchMachineIngress(access?:Readonly<ReviewedMachineAccess>,rpc?:Readonly<WatchMachineRpc>) {
 if(!access||!rpc||typeof rpc.watchEnrollment!=="function"||typeof rpc.watchPublication!=="function"||
  typeof rpc.watchOwnerSnapshot!=="function"||
  !/^https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)+\/v1\/watch\/moments\/machine$/.test(access.endpoint)||
  !/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/.test(access.issuer)||
  !/^[a-f0-9]{64}$/.test(access.audience)||!(/^[a-f0-9]{32}\.access$/.test(access.bridgeServiceIdentity)))return async()=>closed();
 const policy=Object.freeze({...access});
 const resolve=access.resolveVerificationKey??createWatchAccessKeyResolver(access.issuer);
 return async(request:Request)=>{
  if(request.url!==policy.endpoint||request.method!=="POST")return closed();
  if(!isJSON(request.headers)||["origin","cookie","authorization","proxy-authorization","content-encoding",
   "sec-fetch-site","sec-fetch-mode"].some(h=>request.headers.has(h)))return denied();
  let submitted=false;
  try{
   const signal=AbortSignal.any([request.signal,AbortSignal.timeout(10_000)]);
   const token=request.headers.get("cf-access-jwt-assertion");
   const isCurrent=token&&await verified(token,policy,resolve,signal);
   if(!isCurrent)return denied();
   const {envelope:{action,proof,wire}}=await readWatchMachineEnvelope(request,signal);
   if(!isCurrent())return denied();
   // Only the named RPC receives the exact signed payload. No caller/Access headers,
   // owner/realm selections, cookies, or separate identity are forwarded.
   submitted=true;
   const pending=action==="owner_snapshot"?rpc.watchOwnerSnapshot(proof,wire):
    (watchMachineEnrollmentActions as readonly string[]).includes(action)?rpc.watchEnrollment(proof,action as EnrollmentAction,wire):
    rpc.watchPublication(proof,action as PublicationAction,wire);
   const result=await bounded(pending,signal);
   if(!isCurrent())return unknown();
   const response=await readWatchMachineResult(result,signal);
   return isCurrent()?response:unknown();
  }catch{return submitted?unknown():denied();}
 };
}

/** Dedicated deployment adapter. The default is closed: configuring env booleans alone
 * cannot establish protected bridge policy or the target named RPC service. */
export function createSharedWatchMachineWorker<Env>(select:(env:Env)=>
 Readonly<{access:ReviewedMachineAccess;rpc:WatchMachineRpc}>|null=()=>null) {
 return {async fetch(request:Request,env:Env) {
  try{
   const ready=select(env);
   if(!ready)return closed();
   return await createSharedWatchMachineIngress(ready.access,ready.rpc)(request);
  }catch{return closed();}
 }};
}
export default createSharedWatchMachineWorker();

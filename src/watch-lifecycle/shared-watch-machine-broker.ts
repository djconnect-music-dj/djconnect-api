/** Core-facing project broker. Deployment must bind genuinely qualified central verification. */
import {readWatchMachineEnvelope,readWatchMachineResult,watchMachineInputContentType,watchMachinePath,
 type WatchMachineEnvelope} from "./shared-watch-machine-ingress";

export interface VerifiedWatchBrokerCall {
 readonly scopeSha256:string;
 readonly replaySha256:string;
 readonly expiresAtMs:number;
 assertCurrent():void;
}
export interface WatchBrokerReplay {
 claim(scopeSha256:string,replaySha256:string,expiresAtMs:number,signal:AbortSignal):Promise<boolean>;
}
interface BrokerTransport {
 readonly endpoint:string;
 readonly edgeEndpoint:string;
 replay:WatchBrokerReplay;
 /** Custody belongs to the project broker, never HA input or repo config. */
 accessIdentity(signal:AbortSignal):Promise<Readonly<{clientId:string;clientSecret:string}>|null>;
 fetchEdge:typeof fetch;
 assertCurrent():void;
}
interface ProjectBroker extends BrokerTransport {
 verify(envelope:WatchMachineEnvelope,signal:AbortSignal):Promise<VerifiedWatchBrokerCall|null>;
}
interface AdvisoryBrokerPreflight {
 readonly kind:"watch-machine-routing-only";
 readonly scopeSha256:string;
 readonly replaySha256:string;
 readonly expiresAtMs:number;
}
interface AdvisoryProjectBroker extends BrokerTransport {
 prepareRoute(envelope:WatchMachineEnvelope,signal:AbortSignal):Promise<AdvisoryBrokerPreflight|null>;
}
type Ports=Readonly<ProjectBroker | AdvisoryProjectBroker>;
const headers={"cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer"};
const closed=()=>new Response(null,{status:404,headers});
const denied=()=>Response.json({error:"watch_broker_unavailable"},{status:403,headers});
const unknown=()=>Response.json({error:"watch_broker_outcome_unknown"},{status:503,headers});
const digest=/^[a-f0-9]{64}$/;
function exact(value:string) {
 try{
  const url=new URL(value);
  return url.protocol==="https:"&&/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z][a-z0-9-]*$/.test(url.hostname)&&!url.username&&!url.password&&!url.port&&
   url.pathname===watchMachinePath&&url.href===url.origin+watchMachinePath&&url.href===value;
 }catch{return false;}
}
function current(check:()=>void) {
 const result:unknown=check();
 if(result instanceof Promise)void result.catch(()=>{});
 if(result!==undefined)throw Error("watch_broker_not_current");
}
function bounded<T>(pending:Promise<T>,signal:AbortSignal):Promise<T> {
 if(signal.aborted){void pending.catch(()=>{});return Promise.reject(signal.reason);}
 return new Promise((ok,fail)=>{
  const abort=()=>fail(signal.reason);
  signal.addEventListener("abort",abort,{once:true});
  void pending.then(ok,fail).finally(()=>signal.removeEventListener("abort",abort));
 });
}
export function createSharedWatchMachineBroker(ports?:Ports) {
 if(!ports||!exact(ports.endpoint)||!exact(ports.edgeEndpoint)||ports.endpoint===ports.edgeEndpoint||
  !ports.replay||typeof ports.replay.claim!=="function"||
  ("prepareRoute" in ports?typeof ports.prepareRoute!=="function":typeof ports.verify!=="function")||
  typeof ports.accessIdentity!=="function"||typeof ports.fetchEdge!=="function"||typeof ports.assertCurrent!=="function")return async()=>closed();
 const {endpoint,edgeEndpoint}=ports;
 return async(request:Request)=>{
  if(request.method!=="POST"||request.url!==endpoint)return closed();
  if(!watchMachineInputContentType(request.headers)||["authorization","proxy-authorization","cookie","origin","content-encoding",
   "sec-fetch-site","sec-fetch-mode","cf-access-jwt-assertion","cf-access-client-id","cf-access-client-secret"]
   .some(name=>request.headers.has(name)))return denied();
  let contacted=false;
  try{
   const signal=AbortSignal.any([request.signal,AbortSignal.timeout(10_000)]);
   current(()=>ports.assertCurrent());
   const {raw,envelope}=await readWatchMachineEnvelope(request,signal);
   const advisory="prepareRoute" in ports;
   const candidate=await bounded<AdvisoryBrokerPreflight|VerifiedWatchBrokerCall|null>(advisory?ports.prepareRoute(envelope,signal):ports.verify(envelope,signal),signal);
   if(!candidate||(advisory?
    !("kind" in candidate)||candidate.kind!=="watch-machine-routing-only"||"assertCurrent" in candidate:
    !("assertCurrent" in candidate)||typeof candidate.assertCurrent!=="function")||
    !digest.test(candidate.scopeSha256)||!digest.test(candidate.replaySha256)||
    !Number.isSafeInteger(candidate.expiresAtMs)||candidate.expiresAtMs<=Date.now()||candidate.expiresAtMs>Date.now()+30_000)return denied();
   const guard=()=>{
    signal.throwIfAborted();
    if(Date.now()>=candidate.expiresAtMs)throw Error("watch_broker_not_current");
    current(()=>ports.assertCurrent());
    // In the routing-only path, lease/recipient/currentness is strictly the
    // receiving actor’s responsibility. The broker owns only transport,
    // constrained replay and the separately approved bridge lifetime.
    if(!advisory&&"assertCurrent" in candidate&&typeof candidate.assertCurrent==="function")current(()=>candidate.assertCurrent());
   };
   guard();
   if(!await bounded(ports.replay.claim(candidate.scopeSha256,candidate.replaySha256,candidate.expiresAtMs,signal),signal))return denied();
   guard();
   const access=await bounded(ports.accessIdentity(signal),signal);
   if(!access||!/^[a-f0-9]{32}\.access$/.test(access.clientId)||typeof access.clientSecret!=="string"||
    !/^[A-Za-z0-9_=-]{32,512}$/.test(access.clientSecret))return denied();
   guard();
   contacted=true;
   const result=await bounded(ports.fetchEdge(edgeEndpoint,{method:"POST",body:raw,cache:"no-store",redirect:"manual",signal,
    headers:{"content-type":"application/json","accept":"application/json","accept-encoding":"identity",
     "cf-access-client-id":access.clientId,"cf-access-client-secret":access.clientSecret}}),signal);
   guard();
   if(result.url&&result.url!==edgeEndpoint)return unknown();
   const reply=await readWatchMachineResult(result,signal);
   guard();
   return reply;
  }catch{return contacted?unknown():denied();}
 };
}

export function createSharedWatchProjectBrokerWorker<Env>(select:(env:Env)=>Ports|null=()=>null) {
 return {async fetch(request:Request,env:Env) {
  try {
   const ports=select(env);
   return ports?await createSharedWatchMachineBroker(ports)(request):closed();
  }catch{return closed();}
 }};
}
export default createSharedWatchProjectBrokerWorker();

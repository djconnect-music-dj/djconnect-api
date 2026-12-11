/** Private Watch edge mount. Only protected named bindings can supply authority. */
import {createSharedWatchMachineIngress,watchMachinePath,type WatchMachineRpc} from "./shared-watch-machine-ingress";

const endpoint="https://watch-machine-edge.djconnect.dev"+watchMachinePath;
const teamIssuer=/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/;
const digest=/^[a-f0-9]{64}$/;
const serviceIdentity=/^[a-f0-9]{32}\.access$/;
const kidPattern=/^[A-Za-z0-9_-]{1,128}$/;
const b64url=/^[A-Za-z0-9_-]+$/;
const maxPermitMs=15_000;
const headers={"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const closed=()=>new Response(null,{status:404,headers});
const denied=()=>Response.json({error:"watch_machine_unavailable"},{status:403,headers});

interface EdgePermit {
 readonly endpoint: string;
 readonly issuer: string;
 readonly audience: string;
 readonly bridgeServiceIdentity: string;
 readonly generation: string;
 readonly observedAtMs: number;
 readonly expiresAtMs: number;
}
interface EdgeCustodian {
 readWatchEdgePermit():Promise<unknown>;
 readWatchEdgeAccessKey(generation:string,kid:string):Promise<unknown>;
}
interface EdgeEnvironment {
 WATCH_MACHINE_EDGE_CUSTODIAN?:EdgeCustodian;
 WATCH_MACHINE_AUTHORITY?:WatchMachineRpc;
}

function readPermit(value:unknown,now:number):Readonly<EdgePermit>|null {
 if(!value||typeof value!=="object"||Array.isArray(value))return null;
 const o=value as Partial<EdgePermit>;
 if(Object.keys(o).sort().join()!=="audience,bridgeServiceIdentity,endpoint,expiresAtMs,generation,issuer,observedAtMs"||
  o.endpoint!==endpoint||typeof o.issuer!=="string"||!teamIssuer.test(o.issuer)||
  typeof o.audience!=="string"||!digest.test(o.audience)||/^0+$/.test(o.audience)||
  typeof o.bridgeServiceIdentity!=="string"||!serviceIdentity.test(o.bridgeServiceIdentity)||
  typeof o.generation!=="string"||!digest.test(o.generation)||/^0+$/.test(o.generation)||
  typeof o.observedAtMs!=="number"||typeof o.expiresAtMs!=="number"||
  !Number.isSafeInteger(o.observedAtMs)||!Number.isSafeInteger(o.expiresAtMs)||
  o.observedAtMs>now||o.observedAtMs<=0||o.expiresAtMs<=now||o.expiresAtMs-o.observedAtMs>maxPermitMs)return null;
 return Object.freeze({...o}) as Readonly<EdgePermit>;
}
function equal(a:Readonly<EdgePermit>,b:Readonly<EdgePermit>|null){
 return b!==null&&a.endpoint===b.endpoint&&a.issuer===b.issuer&&a.audience===b.audience&&
  a.bridgeServiceIdentity===b.bridgeServiceIdentity&&a.generation===b.generation&&
  a.observedAtMs===b.observedAtMs&&a.expiresAtMs===b.expiresAtMs;
}
async function keyFrom(value:unknown,kid:string) {
 if(!value||typeof value!=="object"||Array.isArray(value))return null;
 const r=value as JsonWebKey&{kid?:string};
 if(r.kid!==kid||r.kty!=="RSA"||r.alg!=="RS256"||r.use!=="sig"||
  typeof r.n!=="string"||r.n.length<342||r.n.length>683||!b64url.test(r.n)||
  typeof r.e!=="string"||r.e.length>8||!b64url.test(r.e))return null;
 return crypto.subtle.importKey("jwk",{kty:r.kty,alg:r.alg,use:r.use,n:r.n,e:r.e},
  {name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
}
async function bounded<T>(start:()=>Promise<T>,signal:AbortSignal):Promise<T> {
 signal.throwIfAborted();
 let reject:(reason:unknown)=>void;
 const timeout=new Promise<never>((_,r)=>{reject=r;});
 const abort=()=>reject(signal.reason);
 signal.addEventListener("abort",abort,{once:true});
 try {
  return await Promise.race([start(),timeout]);
 }finally{signal.removeEventListener("abort",abort);}
}

export default {async fetch(request:Request,env:EdgeEnvironment):Promise<Response> {
 if(request.url!==endpoint||request.method!=="POST")return closed();
 const custodian=env.WATCH_MACHINE_EDGE_CUSTODIAN,rpc=env.WATCH_MACHINE_AUTHORITY;
 if(typeof custodian?.readWatchEdgePermit!=="function"||typeof custodian.readWatchEdgeAccessKey!=="function"||
  typeof rpc?.watchEnrollment!=="function"||typeof rpc.watchPublication!=="function"||
  typeof rpc.watchOwnerSnapshot!=="function")return closed();
 try{
  const signal=AbortSignal.any([request.signal,AbortSignal.timeout(9500)]);
  const permit=readPermit(await bounded(()=>custodian.readWatchEdgePermit(),signal),Date.now());
  if(!permit)return closed();
  const current=async()=>!signal.aborted&&Date.now()<permit.expiresAtMs&&equal(permit,
   readPermit(await bounded(()=>custodian.readWatchEdgePermit(),signal),Date.now()));
  const guarded=async(send:()=>Promise<Response>)=>await current()?send():denied();
  return createSharedWatchMachineIngress({...permit,
   resolveVerificationKey:async kid=>{
    if(!kidPattern.test(kid)||!await current())return null;
    const value=await bounded(()=>custodian.readWatchEdgeAccessKey(permit.generation,kid),signal);
    return await current()?keyFrom(value,kid):null;
   },
  },{
   watchEnrollment:(p,a,w)=>guarded(()=>rpc.watchEnrollment(p,a,w)),
   watchPublication:(p,a,w)=>guarded(()=>rpc.watchPublication(p,a,w)),
   watchOwnerSnapshot:(p,w)=>guarded(()=>rpc.watchOwnerSnapshot(p,w)),
  })(request);
 }catch{return closed();}
}} satisfies ExportedHandler<EdgeEnvironment>;

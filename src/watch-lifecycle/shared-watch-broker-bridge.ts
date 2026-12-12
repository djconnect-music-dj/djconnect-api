/** Reviewed request-local transport selection. Never grants owner admission. */
import {watchMachinePath} from "./shared-watch-machine-ingress";

const edgeEndpoint="https://watch-machine-edge.djconnect.dev"+watchMachinePath;
const client=/^[a-f0-9]{32}\.access$/;
const digest=/^[a-f0-9]{64}$/;
export interface BrokerBridgeSelection {
 readonly endpoint:string;
 readonly clientId:string;
 readonly revisionSha256:string;
 readonly expiresAtMs:number;
 /** Synchronous fence from the reviewed private broker deployment, not an env flag. */
 assertCurrent():void;
}
export interface BrokerBridgeCustody<Env> {
 select(env:Env):Readonly<BrokerBridgeSelection>|null;
 /** Must address only the selected Broker's private secret recipient. */
 readSecret(env:Env, selectionSha256:string, signal:AbortSignal):Promise<string|null>;
 /** Reviewed private transport, not supplied by the request or env. */
 fetchEdge:typeof fetch;
}

function validEndpoint(endpoint:string) {
 try {
  const u=new URL(endpoint);
  return u.protocol==="https:"&&u.hostname.endsWith(".djconnect.dev")&&
   !["api.djconnect.dev","ha-dev.djconnect.dev","watch-ha-dev.djconnect.dev","watch-machine-edge.djconnect.dev"].includes(u.hostname)&&
   endpoint===u.origin+watchMachinePath&& !u.port;
 }catch{return false;}
}

/** Copy one exact scoped selection and re-read it at every existing Broker
 * fence. The generic Broker calls readSecret only after the stable replay
 * claim. Authority and Edge still enforce their own independent controls. */
export function createClosedWatchBrokerBridge<Env>(custody?:Readonly<BrokerBridgeCustody<Env>>) {
 if(!custody)return (_env:Env)=>null;
 const select=custody.select.bind(custody),readSecret=custody.readSecret.bind(custody),fetchEdge=custody.fetchEdge.bind(custody);
 return (env:Env)=>{
  const raw=select(env);
  if(!raw)return null;
  const {endpoint,clientId,revisionSha256,expiresAtMs}=raw;
  if(!validEndpoint(endpoint)||!client.test(clientId)||!digest.test(revisionSha256)||
   revisionSha256==="0".repeat(64)||!Number.isSafeInteger(expiresAtMs)||expiresAtMs<=Date.now())return null;
  const assertCurrent=()=>{
   const fresh=select(env);
   if(Date.now()>=expiresAtMs||!fresh||fresh.endpoint!==endpoint||fresh.clientId!==clientId||
    fresh.revisionSha256!==revisionSha256||fresh.expiresAtMs!==expiresAtMs)throw Error("watch_broker_bridge_not_current");
   const checked:unknown=fresh.assertCurrent();
   if(checked instanceof Promise)void checked.catch(()=>{});
   if(checked!==undefined)throw Error("watch_broker_bridge_not_current");
  };
  assertCurrent();
  return Object.freeze({endpoint,edgeEndpoint,assertCurrent,fetchEdge,
   async accessIdentity(signal:AbortSignal){
    signal.throwIfAborted();assertCurrent();
    const clientSecret=await readSecret(env,revisionSha256,signal);
    signal.throwIfAborted();assertCurrent();
    return typeof clientSecret==="string"?Object.freeze({clientId,clientSecret}):null;
   },
  });
 };
}

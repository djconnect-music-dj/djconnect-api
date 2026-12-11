/** Local, unmounted disabled-baseline commissioning contract.
 * Cloudflare Access authenticates the commissioning service, never an HA owner. */
export interface CommissioningAccessPolicy {
 readonly issuer:string;
 readonly audience:string;
 readonly serviceIdentity:string;
 readonly rpcService:string;
}
export interface CommissioningCoordinate {
 readonly installation:string;
 readonly receiver:string;
 readonly incarnation:string;
 readonly restoreEpoch:number;
 readonly ownerHash:string;
 readonly requestHash:string;
 readonly operationId:string;
}
export interface CommissioningWitness extends CommissioningCoordinate {
 readonly issuerKeyHash:string;
 readonly issuedMs:number;
 readonly expiresMs:number;
}
/** Ports are inside a reviewed trust boundary. Both verifiers must check
 * signatures and current enrollment; parses or caller-supplied flags don't qualify. */
export interface CommissioningPorts {
 verifyAccess(policy:Readonly<CommissioningAccessPolicy>,signal:AbortSignal):
  Promise<Readonly<CommissioningAccessPolicy & {expiresMs:number}> | null>;
 verifyOperatorWitness(signal:AbortSignal):Promise<Readonly<CommissioningWitness> | null>;
 verifyRestoreWitness(signal:AbortSignal):Promise<Readonly<CommissioningWitness> | null>;
 /** Must be atomic at the exact named authority: compare current disabled
  * baseline and restore order, check deadlines and consume operation once.
  * No ordinary enrollment, recipient admission, lease, or delivery effects. */
 consumeDisabledBaseline(
  scope:Readonly<CommissioningCoordinate>, deadlineMs:number, signal:AbortSignal,
 ):Promise<"enrolled_non_delivery"|"denied">;
}
const hex=/^[a-f0-9]{64}$/;
export function createWatchCommissioningContract(config?:Readonly<{
 access:CommissioningAccessPolicy;operatorKeyHash:string;restoreKeyHash:string;
}>,ports?:Readonly<CommissioningPorts>){
 if(!config||!ports)return null;
 const access=Object.freeze({...config.access});
 const {operatorKeyHash,restoreKeyHash}=config;
 if(!/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/.test(access.issuer)||
  !hex.test(access.audience)||!(/^[a-f0-9]{32}\.access$/.test(access.serviceIdentity))||
  access.rpcService!=="djc-watch-machine-authority"||
  !hex.test(operatorKeyHash)||!hex.test(restoreKeyHash)||operatorKeyHash===restoreKeyHash)return null;
 const p={access:ports.verifyAccess.bind(ports),operator:ports.verifyOperatorWitness.bind(ports),
  restore:ports.verifyRestoreWitness.bind(ports),consume:ports.consumeDisabledBaseline.bind(ports)};
 return async (expected:Readonly<CommissioningCoordinate>,callerSignal:AbortSignal)=>{
  const e=Object.freeze({...expected});
  if(![e.installation,e.receiver,e.incarnation,e.operationId].every(v=>typeof v==="string"&&/^[A-Za-z0-9._~-]{1,160}$/.test(v))||
     !hex.test(e.ownerHash)||!hex.test(e.requestHash)||!Number.isSafeInteger(e.restoreEpoch)||e.restoreEpoch<1)return "denied";
  const signal=AbortSignal.any([callerSignal,AbortSignal.timeout(3000)]);
  let submitted=false;
  try {
   signal.throwIfAborted();
   const began=Date.now();
   const a=await p.access(access,signal);
   if(!a||a.issuer!==access.issuer||a.audience!==access.audience||a.serviceIdentity!==access.serviceIdentity||
    a.rpcService!==access.rpcService||!Number.isSafeInteger(a.expiresMs)||a.expiresMs<=Date.now())return "denied";
   const accessExpires=a.expiresMs;
   const o=await p.operator(signal);
   const op=o&&Object.freeze({...o});
   const r=await p.restore(signal);
   const restore=r&&Object.freeze({...r});
   const now=Date.now();
   const matches=(w:Readonly<CommissioningWitness>|null,key:string)=>w&&
    w.issuerKeyHash===key&&w.installation===e.installation&&w.receiver===e.receiver&&w.incarnation===e.incarnation&&
    w.restoreEpoch===e.restoreEpoch&&w.ownerHash===e.ownerHash&&w.requestHash===e.requestHash&&w.operationId===e.operationId&&
    Number.isSafeInteger(w.issuedMs)&&Number.isSafeInteger(w.expiresMs)&&w.issuedMs>0&&w.issuedMs<=now&&
    now-w.issuedMs<30_000&&w.expiresMs>now&&w.expiresMs<=w.issuedMs+30_000;
   if(!op||!restore||!matches(op,operatorKeyHash)||!matches(restore,restoreKeyHash))return "denied";
   const deadline=Math.min(accessExpires,op.expiresMs,restore.expiresMs,began+3000);
   if(now<began||now>=deadline)return "denied";
   signal.throwIfAborted();
   submitted=true;
   const result=await p.consume(e,deadline,signal);
   return signal.aborted||Date.now()>=deadline?"outcome_unknown":result==="enrolled_non_delivery"?result:"denied";
  }catch{return submitted?"outcome_unknown":"denied";}
 };
}

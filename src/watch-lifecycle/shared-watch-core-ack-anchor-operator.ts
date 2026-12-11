/** Protected, unmounted actor-side writer for Core ACK verification anchors.
 * A command proves only operator intent for this exact actor, not a recipient
 * grant. Independent selection, restore fencing and trust pins are required. */
import {sha256Hex} from "../crypto";
import {canonical,parseStrictJson} from "../surface-push/wire";
import {watchDispatchScopeBinding,watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";
import {watchCoreAckAnchorSchema} from "./shared-watch-core-ack-verifier";

const identifier=/^[A-Za-z0-9._~-]{1,160}$/;
const digest=/^[a-f0-9]{64}$/;
const own=(v:unknown,keys:readonly string[]):v is Record<string,unknown>=>!!v&&typeof v==="object"&&!Array.isArray(v)&&
 Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const has=(v:unknown,re:RegExp):v is string=>typeof v==="string"&&re.test(v);
const positive=(v:unknown):v is number=>typeof v==="number"&&Number.isSafeInteger(v)&&v>0;
const encoder=new TextEncoder();
const purpose="DJC-WATCH-CORE-ACK-ANCHOR-OPERATOR-V1";
const pairKeys=["pair_binding","pair_generation","profile_binding"];

interface Pin {
 readonly kid:string;
 readonly fingerprintSha256:string;
 readonly publicKey:Readonly<{kty:"EC";crv:"P-256";x:string;y:string}>;
}
interface Scope {
 readonly scope:WatchDispatchScope;
 readonly owner_hash:string;
 readonly device:string;
 readonly credential:string;
 readonly machine_generation:number;
 readonly core_pair:Readonly<{pair_binding:string;pair_generation:string;profile_binding:string}>;
}
interface WatchCoreAckAnchorOperatorPorts {
 readonly actor:DurableObjectState;
 readonly namespace:Pick<DurableObjectNamespace,"idFromName">;
 readonly operator:Pin;
 readonly coreSigner:Pin;
 /** Independently selected committed reader/pair and current restoration epoch.
  * Must be synchronous and actor-local. A request or D1 poll is not authority.
  * Withdrawal selection is intentionally distinct from active enrollment. */
 assertCurrent(scope:Readonly<Scope>,action:"install"|"withdraw"):void;
}

function rawBase64Url(value:unknown,length:number) {
 if(!has(value,/^[A-Za-z0-9_-]+$/)||value.length!==Math.ceil(length*8/6))return null;
 const raw=atob(value.replaceAll("-","+").replaceAll("_","/"));
 if(raw.length!==length||btoa(raw).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")!==value)return null;
 return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function pinKey(pin:Pin) {
 const {kty,crv,x,y}=pin.publicKey;
 const jwk={kty,crv,x,y};
 if(!has(pin.kid,identifier)||!has(pin.fingerprintSha256,digest)||kty!=="EC"||crv!=="P-256"||
    !rawBase64Url(x,32)||!rawBase64Url(y,32)||await sha256Hex(canonical(jwk))!==pin.fingerprintSha256)return null;
 return crypto.subtle.importKey("jwk",jwk,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
}
const immutablePin=(pin:Pin)=>Object.freeze({...pin,publicKey:Object.freeze({...pin.publicKey})});

export function createWatchCoreAckAnchorOperator(ports?:Readonly<WatchCoreAckAnchorOperatorPorts>) {
 const operator=ports&&immutablePin(ports.operator),coreSigner=ports&&immutablePin(ports.coreSigner);
 const externalCurrent=ports?.assertCurrent.bind(ports);
 return async(envelope:unknown,signal:AbortSignal):Promise<"installed"|"withdrawn"|"denied"|"outcome_unknown">=>{
  if(!ports||!operator||!coreSigner||!externalCurrent)return "denied";
  let wrote=false;
  try {
   const started=Date.now();
   signal.throwIfAborted();
   if(operator.kid===coreSigner.kid||operator.fingerprintSha256===coreSigner.fingerprintSha256||
    !own(envelope,["kid","body","signature"])||envelope.kid!==operator.kid||
    typeof envelope.body!=="string"||envelope.body.length>4096)return "denied";
   const bytes=rawBase64Url(envelope.signature,64),body=envelope.body;
   if(!bytes)return "denied";
   const v=parseStrictJson(body);
   if(!own(v,["v","action","revision","issued_ms","expires_ms","selection","core_kid","core_fingerprint"])||
    canonical(v)!==body||v.v!==1||(v.action!=="install"&&v.action!=="withdraw")||
    !positive(v.revision)||!positive(v.issued_ms)||!positive(v.expires_ms)||
    v.issued_ms>started||started>=v.expires_ms||v.expires_ms-v.issued_ms>30_000||
    v.core_kid!==coreSigner.kid||v.core_fingerprint!==coreSigner.fingerprintSha256||
    !own(v.selection,["scope","owner_hash","device","credential","machine_generation","core_pair"]))return "denied";
   const {scope,owner_hash,device,credential,machine_generation,core_pair}=v.selection;
   if(!own(scope,["installation","receiver","incarnation","epoch","key_fingerprint"])||
    !has(owner_hash,digest)||!has(device,/^djconnect-watchos-[A-Za-z0-9]{12}$/)||!has(credential,identifier)||
    !positive(machine_generation)||!own(core_pair,pairKeys)||!has(core_pair.pair_binding,digest)||
    !has(core_pair.pair_generation,/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)||
    !has(core_pair.profile_binding,/^[a-f0-9]{32}$/))return "denied";
   const selected=Object.freeze({scope:Object.freeze(scope as unknown as WatchDispatchScope),
    owner_hash,device,credential,machine_generation,core_pair:Object.freeze(core_pair as Scope["core_pair"])});
   if(!watchDispatchScopeBinding(selected.scope))return "denied";
   const actorName=await watchRestoreActorName(selected.scope);
   if(!actorName||!ports.actor.id.equals(ports.namespace.idFromName(actorName)))return "denied";
   const action=v.action, expires=v.expires_ms, revision=v.revision;
   const current=()=>{
    signal.throwIfAborted();
    const at=Date.now();
    if(at<started||at>=expires)throw Error("watch_operator_lease_stale");
    const result:unknown=externalCurrent(selected,action);
    if(result===undefined)return;
    if(result instanceof Promise)void result.catch(()=>{});
    throw Error("watch_operator_must_be_synchronous");
   };
   const [key,coreKey]=await Promise.all([pinKey(operator),pinKey(coreSigner)]);
   if(!key||!coreKey||!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,bytes,
    encoder.encode(canonical([purpose,operator.kid,body]))))return "denied";
   current();
   const binding=canonical(["DJC-WATCH-CORE-ORDINARY-ACK-ANCHOR-V1",coreSigner.kid,coreSigner.fingerprintSha256,
    selected.scope,owner_hash,device,credential,machine_generation,core_pair]);
   const sql=ports.actor.storage.sql;
   if(action==="install"){
    if(revision!==1)return "denied";
    // Reserve in a non-readable state: if the first durability readback or
    // external fence is lost, the verifier stays closed and no retry can adopt
    // this operation. Only this invocation can finish the exact reservation.
    wrote=ports.actor.storage.transactionSync(()=>{
     current();
     sql.exec(watchCoreAckAnchorSchema.replace("CREATE TABLE ","CREATE TABLE IF NOT EXISTS "));
     return sql.exec("INSERT OR IGNORE INTO watch_core_ack_anchor_v1 VALUES (1,1,'withdrawn',?) RETURNING singleton",
      binding).toArray().length===1;
    });
    if(!wrote)return "denied";
    await ports.actor.storage.sync();
    current();
    if(!ports.actor.storage.transactionSync(()=>{
     current();
     return sql.exec(`UPDATE watch_core_ack_anchor_v1 SET state='active'
      WHERE singleton=1 AND revision=1 AND state='withdrawn' AND binding=? RETURNING singleton`,binding).toArray().length===1;
    }))return "outcome_unknown";
   }else{
    if(revision!==2)return "denied";
    wrote=ports.actor.storage.transactionSync(()=>{
     current();
     // Permit an independently authorized withdrawal to consume a matching
     // pending install as well as an active one; it cannot race open later.
     return sql.exec(`UPDATE watch_core_ack_anchor_v1 SET revision=2,state='withdrawn'
      WHERE singleton=1 AND revision=1 AND binding=? RETURNING singleton`,binding).toArray().length===1;
    });
    if(!wrote)return "denied";
   }
   await ports.actor.storage.sync();
   current();
   if(sql.exec(`SELECT revision FROM watch_core_ack_anchor_v1 WHERE singleton=1 AND
    revision=? AND state=? AND binding=?`,revision,action==="install"?"active":"withdrawn",binding).toArray().length!==1)
    return "outcome_unknown";
   return action==="install"?"installed":"withdrawn";
  }catch{return wrote?"outcome_unknown":"denied";}
 };
}

/** Private, unmounted selector. Signed review and independently live cursor
 * evidence are not interchangeable, and neither a receipt nor actor storage
 * can appoint its own trust roots. This has no publisher or route. */
import {sha256Hex} from "../crypto";
import {canonical,parseStrictJson} from "../surface-push/wire";
import {boundedWork} from "../watch-moment/service";
import {watchRestoreActorName,type WatchDispatchScope} from "./dispatch-identity";

const reviewPurpose="DJC-WATCH-CORE-ACK-OPERATOR-TRUST-PACKAGE-V1";
const cursorPurpose="DJC-WATCH-CORE-ACK-NONROLLBACK-CURSOR-V1";
const digest=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9._~-]{1,160}$/;
const commit=/^[a-f0-9]{40}$/;
const encoder=new TextEncoder();
const exact=(v:unknown,keys:readonly string[]):v is Record<string,unknown>=>!!v&&typeof v==="object"&&!Array.isArray(v)&&
 Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const has=(v:unknown,re:RegExp):v is string=>typeof v==="string"&&re.test(v);
const pos=(v:unknown):v is number=>typeof v==="number"&&Number.isSafeInteger(v)&&v>0;
const hex=(v:Uint8Array)=>Array.from(v,x=>x.toString(16).padStart(2,"0")).join("");

interface KeyPin {
 readonly kid:string;
 readonly fingerprintSha256:string;
 readonly publicKey:Readonly<{kty:"EC";crv:"P-256";x:string;y:string}>;
}
interface Cursor {
 readonly restore_epoch:string;
 readonly revision:number;
 readonly head_sha256:string;
 readonly state:"eligible"|"withdraw_only"|"retired";
}
interface CursorRequest {
 readonly challenge:string;
 readonly package_sha256:string;
 readonly actor_name:string;
 readonly selection_sha256:string;
}
interface WatchAckTrustPorts {
 readonly actor:DurableObjectState;
 readonly namespace:Pick<DurableObjectNamespace,"idFromName">;
 readonly relaySource:string;
 readonly coreSource:string;
 readonly reviewRoot:Readonly<KeyPin>;
 readonly cursorRoot:Readonly<KeyPin>;
 /** Independently managed, authenticated append-only service, outside the
  * receiver actor's restoration domain. Sign the current head for this fresh
  * challenge, not a locally reported checkpoint or qualification artifact. */
 readIndependentCursor(request:Readonly<CursorRequest>,signal:AbortSignal):Promise<unknown>;
 /** Read exact locally installed cursor from this actor synchronously. A
  * restore mismatch closes; this interface intentionally cannot repair it. */
 readActorCursor(packageSha256:string,selectionSha256:string):unknown;
}

function raw64(v:unknown,bytes:number) {
 if(!has(v,/^[A-Za-z0-9_-]+$/)||v.length!==Math.ceil(bytes*8/6))return null;
 const raw=atob(v.replaceAll("-","+").replaceAll("_","/"));
 if(raw.length!==bytes||btoa(raw).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")!==v)return null;
 return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function keyFrom(raw:unknown) {
 if(!exact(raw,["kid","fingerprintSha256","publicKey"])||!has(raw.kid,id)||!has(raw.fingerprintSha256,digest)||
  !exact(raw.publicKey,["kty","crv","x","y"]))return null;
 const {kty,crv,x,y}=raw.publicKey;
 if(kty!=="EC"||crv!=="P-256"||!has(x,/^[A-Za-z0-9_-]+$/)||!has(y,/^[A-Za-z0-9_-]+$/)||!raw64(x,32)||!raw64(y,32))return null;
 const publicKey=Object.freeze({kty,crv,x,y}),fingerprintSha256=raw.fingerprintSha256;
 if(await sha256Hex(canonical(publicKey))!==fingerprintSha256)return null;
 const key=await crypto.subtle.importKey("jwk",publicKey,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
 return {key,pin:Object.freeze({kid:raw.kid,fingerprintSha256,publicKey})};
}
async function verify(raw:unknown,root:NonNullable<Awaited<ReturnType<typeof keyFrom>>>,purpose:string){
 if(!exact(raw,["kid","body","signature"])||raw.kid!==root.pin.kid||typeof raw.body!=="string"||raw.body.length>8192)return null;
 const proof=raw64(raw.signature,64),body=raw.body;
 if(!proof||!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},root.key,proof,
  encoder.encode(canonical([purpose,root.pin.kid,body]))))return null;
 const value=parseStrictJson(body);
 return canonical(value)===body?{body,value}:null;
}
function asCursor(raw:unknown):Readonly<Cursor>|null {
 if(!exact(raw,["restore_epoch","revision","head_sha256","state"])||!has(raw.restore_epoch,digest)||
  raw.restore_epoch==="0".repeat(64)||!pos(raw.revision)||!has(raw.head_sha256,digest)||raw.head_sha256==="0".repeat(64)||
  (raw.state!=="eligible"&&raw.state!=="withdraw_only"&&raw.state!=="retired"))return null;
 return Object.freeze({restore_epoch:raw.restore_epoch,revision:raw.revision,head_sha256:raw.head_sha256,state:raw.state});
}

export function createWatchCoreAckTrustSelector(reviewed?:Readonly<WatchAckTrustPorts>){
 const copy=(pin:Readonly<KeyPin>)=>Object.freeze({...pin,publicKey:Object.freeze({...pin.publicKey})});
 const ports=reviewed&&Object.freeze({...reviewed,reviewRoot:copy(reviewed.reviewRoot),cursorRoot:copy(reviewed.cursorRoot),
  readIndependentCursor:reviewed.readIndependentCursor.bind(reviewed),readActorCursor:reviewed.readActorCursor.bind(reviewed)});
 return async(reviewEnvelope:unknown,caller:AbortSignal)=>{
  if(!ports||!has(ports.relaySource,commit)||!has(ports.coreSource,commit)||
   ports.relaySource==="0".repeat(40)||ports.coreSource==="0".repeat(40))return null;
  try {
   const started=Date.now(),signal=AbortSignal.any([caller,AbortSignal.timeout(6_000)]);
   signal.throwIfAborted();
   const [reviewRoot,cursorRoot]=await Promise.all([keyFrom(ports.reviewRoot),keyFrom(ports.cursorRoot)]);
   if(!reviewRoot||!cursorRoot||reviewRoot.pin.kid===cursorRoot.pin.kid||
    reviewRoot.pin.fingerprintSha256===cursorRoot.pin.fingerprintSha256)return null;
   const reviewed=await verify(reviewEnvelope,reviewRoot,reviewPurpose),pkg=reviewed?.value;
   if(!reviewed||!exact(pkg,["v","package_id","relay_source","core_source","selection","operator","core_signer","issued_ms","expires_ms"])||
    pkg.v!==1||!has(pkg.package_id,id)||pkg.relay_source!==ports.relaySource||pkg.core_source!==ports.coreSource||
    !pos(pkg.issued_ms)||!pos(pkg.expires_ms)||pkg.issued_ms>started||started>=pkg.expires_ms||
    pkg.expires_ms-pkg.issued_ms>86_400_000||
    !exact(pkg.selection,["scope","owner_hash","device","credential","machine_generation","core_pair"]))return null;
   const {scope,owner_hash,device,credential,machine_generation,core_pair}=pkg.selection;
   if(!exact(scope,["installation","receiver","incarnation","epoch","key_fingerprint"])||!has(owner_hash,digest)||
    !has(device,/^djconnect-watchos-[A-Za-z0-9]{12}$/)||!has(credential,id)||!pos(machine_generation)||
    !exact(core_pair,["pair_binding","pair_generation","profile_binding"])||!has(core_pair.pair_binding,digest)||
    !has(core_pair.pair_generation,/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)||
    !has(core_pair.profile_binding,/^[a-f0-9]{32}$/))return null;
   const actorName=await watchRestoreActorName(scope as unknown as WatchDispatchScope);
   if(!actorName||!ports.actor.id.equals(ports.namespace.idFromName(actorName)))return null;
   const [operator,core]=await Promise.all([keyFrom(pkg.operator),keyFrom(pkg.core_signer)]);
   if(!operator||!core)return null;
   const pins=[reviewRoot.pin,cursorRoot.pin,operator.pin,core.pin];
   if(new Set(pins.map(p=>p.kid)).size!==4||new Set(pins.map(p=>p.fingerprintSha256)).size!==4)return null;
   const request=Object.freeze({challenge:hex(crypto.getRandomValues(new Uint8Array(32))),
    package_sha256:await sha256Hex(reviewed.body),actor_name:actorName,selection_sha256:await sha256Hex(canonical(pkg.selection))});
   const challengedAt=Date.now();
   if(challengedAt<started||challengedAt>=pkg.expires_ms)return null;
   const receipt=await boundedWork(ports.readIndependentCursor(request,signal),signal);
   const attested=await verify(receipt,cursorRoot,cursorPurpose),reply=attested?.value;
   if(!exact(reply,["v","challenge","package_sha256","actor_name","selection_sha256","cursor","issued_ms","expires_ms"])||
    reply.v!==1||Object.entries(request).some(([k,v])=>reply[k]!==v)||
    !pos(reply.issued_ms)||!pos(reply.expires_ms)||reply.issued_ms<challengedAt||
    reply.issued_ms>Date.now()||reply.expires_ms<=Date.now()||reply.expires_ms-reply.issued_ms>6_000)return null;
   const cursor=asCursor(reply.cursor);
   if(!cursor||cursor.state==="retired")return null;
   const expires=Math.min(pkg.expires_ms,reply.expires_ms),binding=canonical(pkg.selection),expected=canonical(cursor);
   const current=()=>{
    signal.throwIfAborted();
    const now=Date.now();
    const local=asCursor(ports.readActorCursor(request.package_sha256,request.selection_sha256));
    if(now<challengedAt||now>=expires||!local||canonical(local)!==expected)throw Error("watch_operator_cursor_not_current");
   };
   current();
   return Object.freeze({operator:operator.pin,coreSigner:core.pin,assertCurrent(selection:unknown,action:"install"|"withdraw"){
    current();
    if(canonical(selection)!==binding||(action!=="install"&&action!=="withdraw")||
     (action==="install"&&cursor.state!=="eligible"))throw Error("watch_operator_selection_not_current");
   }});
  }catch{return null;}
 };
}

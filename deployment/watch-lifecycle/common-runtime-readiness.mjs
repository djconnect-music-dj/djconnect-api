/** Request-local, project-global release fence. Not a source of authority.
 * The authenticated controller, live generation lease, runtime observations,
 * and all owner/provider/route-specific checks are independently provisioned.
 * This module mounts no route/store/provider and reads no env/secret/config. */
const DOMAIN="DJC-INTEGRATED-APPLE-PUSH-READINESS-V1";
const D64=/^[a-f0-9]{64}$/,S40=/^[a-f0-9]{40}$/;
const decimal=/^[1-9][0-9]{0,19}$/;
const base64url=/^[A-Za-z0-9_-]+$/;
const READY_MS=15_000;
const TOP=["schema_version","kind","state","generation","issued_at_ms","expires_at_ms","release","providers","members"];
const RELEASE=["relay_source_sha","relay_source_tree","watch_source_tree","controller_source_tree","assembled_artifact_sha256","final_run_id"];
const MIRROR=["generation","workload_sha256","binding_sha256","ready"];
const PORT=["role","apns_environment","provider_scope_sha256"];
export const CHANNELS=Object.freeze(["ask_dj","live_activity","moments","watch_smart_stack","widgetkit"]);
const roles=[...CHANNELS,"watch_moments"];
export const MEMBERS=Object.freeze(["api","catalog_writer","watch_authority","watch_broker","watch_edge"]);

const need=value=>{if(!value)throw Error("integrated_apple_push_readiness_unavailable");};
const isRecord=value=>value!==null&&typeof value==="object"&&!Array.isArray(value);
const hex=(value,pattern)=>typeof value==="string"&&pattern.test(value);
const int=value=>Number.isSafeInteger(value)&&value>=0;
const exact=(value,fields)=>isRecord(value)&&Object.keys(value).length===fields.length&&fields.every(k=>Object.hasOwn(value,k));
const canonical=value=>{
 if(value===null||typeof value==="string"||typeof value==="boolean"||int(value))return JSON.stringify(value);
 if(Array.isArray(value))return "["+value.map(canonical).join(",")+"]";
 need(isRecord(value));
 return "{"+Object.keys(value).sort().map(key=>JSON.stringify(key)+":"+canonical(value[key])).join(",")+"}";
};
const digest=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),v=>v.toString(16).padStart(2,"0")).join("");
const decodeSignature=value=>{
 need(typeof value==="string"&&value.length===86&&base64url.test(value));
 const raw=Uint8Array.from(atob(value.replaceAll("-","+").replaceAll("_","/")+"=="),c=>c.charCodeAt(0));
 need(raw.length===64&&btoa(String.fromCharCode(...raw)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","")===value);
 return raw;
};
const scopeKey=({role,apns_environment})=>apns_environment+":"+role;
const mirrored=(row,generation)=>exact(row,MIRROR)&&row.generation===generation&&row.ready===true&&
 hex(row.workload_sha256,D64)&&hex(row.binding_sha256,D64);
const ref=(p)=>[p.role,p.apns_environment,p.provider_scope_sha256];
const validScope=(scope)=>Array.isArray(scope)&&scope.length>=roles.length&&scope.length<=2*roles.length&&
 scope.every((p,i)=>exact(p,PORT)&&roles.includes(p.role)&&["sandbox","production"].includes(p.apns_environment)&&
    hex(p.provider_scope_sha256,D64)&&(i===0||scopeKey(scope[i-1])<scopeKey(p)))&&
 roles.every(role=>scope.some(p=>p.role===role))&&
 ["sandbox","production"].every(realm=>scope.some(p=>p.apns_environment===realm))&&
 !scope.some(p=>scope.some(q=>p.provider_scope_sha256===q.provider_scope_sha256&&p.apns_environment!==q.apns_environment));
const authenticCurrent=(fn,active)=>{
 need(typeof fn==="function");
 const outcome=fn(active);
 if(outcome instanceof Promise)void outcome.catch(()=>{});
 need(outcome===undefined); // a cached Boolean/poll/promise is not a synchronous fence
};
export const commonReadinessSigningBytes=payloadCanonical =>
 new TextEncoder().encode(canonical([DOMAIN,payloadCanonical]));

/**
 * reviewed must come from an immutable code wiring port, never from a browser
 * request, copied manifest vars, or the activation statement itself.
 *
 * acquire() MUST hold a monotonic current-generation admission lease whose
 * assertCurrent witnesses synchronous protected retirement/currentness at the
 * effect boundary. Creating a closure over stale state or polling D1 does not
 * satisfy this interface. The live protected lease/owner order is separate.
 *
 * observeLocal() MUST remeasure the selected Worker's READY mirror (installed
 * workload and bindings, same generation); no copied declared values.
 */
export function createCommonRuntimeReadinessGate(reviewed,now=Date.now){
 if(!reviewed)return async()=>null;
 let keyPromise;
 try{
  need(typeof reviewed.acquire==="function"&&typeof reviewed.observeLocal==="function"&&typeof now==="function");
  const release=JSON.parse(canonical(reviewed.release)),providers=JSON.parse(canonical(reviewed.providers));
  need(exact(release,RELEASE)&&hex(release.relay_source_sha,S40)&&hex(release.relay_source_tree,S40)&&
    hex(release.watch_source_tree,S40)&&hex(release.controller_source_tree,S40)&&hex(release.assembled_artifact_sha256,D64)&&
    hex(release.final_run_id,decimal)&&validScope(providers));
  const localWorker=reviewed.localWorker;
  need(MEMBERS.includes(localWorker)&&hex(reviewed.controllerKeySha256,D64));
  need(reviewed.controllerSpki instanceof Uint8Array&&reviewed.controllerSpki.byteLength===91);
  const bytes=Uint8Array.from(reviewed.controllerSpki), keyHash=reviewed.controllerKeySha256;
  const acquire=reviewed.acquire.bind(reviewed),observe=reviewed.observeLocal.bind(reviewed);
  return async({role,apns_environment:realm},signal)=>{
   try{
    need(signal&&!signal.aborted);
    const expected=providers.find(p=>p.role===role&&p.apns_environment===realm);
    need(expected);
    const started=now();
    need(int(started));
    const lease=await acquire(signal);
    need(exact(lease,["generation","stateSha256","canonical","signature","assertCurrent"])&&
      int(lease.generation)&&lease.generation>0&&hex(lease.stateSha256,D64)&&typeof lease.canonical==="string"&&
      lease.canonical.length>0&&lease.canonical.length<=8192&&typeof lease.assertCurrent==="function");
    const payloadText=lease.canonical,signature=lease.signature,witness=lease.assertCurrent.bind(lease);
    const active=Object.freeze({generation:lease.generation,stateSha256:lease.stateSha256});
    const payload=JSON.parse(payloadText);
    need(canonical(payload)===payloadText&&exact(payload,TOP)&&payload.schema_version===1&&
      payload.kind==="integrated_apple_push_readiness_v1"&&payload.state==="ready"&&payload.generation===active.generation&&
      int(payload.issued_at_ms)&&int(payload.expires_at_ms)&&payload.issued_at_ms<=started&&
      payload.expires_at_ms>started&&payload.expires_at_ms-payload.issued_at_ms<=READY_MS);
    need(canonical(payload.release)===canonical(release)&&validScope(payload.providers)&&
      canonical(payload.providers.map(ref))===canonical(providers.map(ref))&&exact(payload.members,MEMBERS)&&
      MEMBERS.every(worker=>mirrored(payload.members[worker],active.generation)));
    const local=canonical(payload.members[localWorker]);
    const assertCurrent=()=>{
      const at=now();
      need(!signal.aborted&&int(at)&&at>=started&&at<payload.expires_at_ms);
      authenticCurrent(witness,active);
      const observed=observe();
      need(mirrored(observed,payload.generation)&&canonical(observed)===local);
    };
    assertCurrent();
    need(await digest(new TextEncoder().encode(payloadText))===active.stateSha256);
    keyPromise??=(async()=>{
     need(await digest(bytes)===keyHash);
     return crypto.subtle.importKey("spki",bytes,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
    })();
    const key=await keyPromise;
    need(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,
      decodeSignature(signature),commonReadinessSigningBytes(payloadText)));
    assertCurrent();
    return Object.freeze({generation:payload.generation,role,apns_environment:realm,
      providerScopeSha256:expected.provider_scope_sha256,expiresAtMs:payload.expires_at_ms,assertCurrent});
   }catch{return null;}
  };
 }catch{return async()=>null;}
}

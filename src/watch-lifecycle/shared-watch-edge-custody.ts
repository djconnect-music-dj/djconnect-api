/** Verify an independently signed, short-lived lease for the named Watch edge.
 * This module is private. It has no provider transport or fallback when trust
 * is absent, invalid, expired or changed.
 */
import {canonical,parseStrictJson} from "../surface-push/wire";
import {watchMachinePath} from "./shared-watch-machine-ingress";

const endpoint="https://watch-machine-edge.djconnect.dev"+watchMachinePath;
const teamIssuer=/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/;
const digest=/^[a-f0-9]{64}$/;
const service=/^[a-f0-9]{32}\.access$/;
const b64url=/^[A-Za-z0-9_-]+$/;
const label=/^[A-Za-z0-9_-]{1,128}$/;
const encode=new TextEncoder();
const decode=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
const ecdsa={name:"ECDSA",hash:"SHA-256"};
type Data=Record<string,unknown>;

function object(v:unknown,keys:string):v is Data {
 return !!v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).sort().join()===keys;
}
function matches(v:unknown,pattern:RegExp):v is string {return typeof v==="string"&&pattern.test(v);}
function b64(v:unknown,max:number):Uint8Array<ArrayBuffer> {
 if(!matches(v,b64url)||v.length>max)throw Error("edge_custody_encoding");
 const raw=atob(v.replaceAll("-","+").replaceAll("_","/"));
 if(btoa(raw).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")!==v)throw Error("edge_custody_encoding");
 return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
function currentPermit(data:unknown,at:number):data is Data {
 return object(data,"audience,bridgeServiceIdentity,endpoint,expiresAtMs,generation,issuer,observedAtMs")&&
  data.endpoint===endpoint&&matches(data.issuer,teamIssuer)&&matches(data.audience,digest)&&!/^0+$/.test(data.audience)&&
  matches(data.bridgeServiceIdentity,service)&&matches(data.generation,digest)&&!/^0+$/.test(data.generation)&&
  typeof data.observedAtMs==="number"&&typeof data.expiresAtMs==="number"&&
  Number.isSafeInteger(data.observedAtMs)&&Number.isSafeInteger(data.expiresAtMs)&&
  data.observedAtMs>0&&data.observedAtMs<=at&&at<data.expiresAtMs&&data.expiresAtMs-data.observedAtMs<=15_000;
}
function validKey(raw:unknown):raw is Data {
 return object(raw,"alg,e,kid,kty,n,use")&&raw.kty==="RSA"&&raw.alg==="RS256"&&raw.use==="sig"&&
  matches(raw.kid,label)&&matches(raw.n,b64url)&&raw.n.length>=342&&raw.n.length<=683&&
  matches(raw.e,b64url)&&raw.e.length<=8;
}

export async function verifyWatchEdgeCustodyLease(envelope:unknown,trustSpki:unknown,clock=Date.now) {
 try{
  if(!object(envelope,"payload,signature"))return null;
  const raw=b64(envelope.payload,24576), signature=b64(envelope.signature,86), spki=b64(trustSpki,512);
  if(signature.byteLength!==64)return null;
  const body=decode.decode(raw), value=parseStrictJson(body);
  if(!object(value,"keys,kind,permit")||value.kind!=="watch_machine_edge_custody_lease_v1"||
   canonical(value)!==body||!currentPermit(value.permit,clock())||
   !Array.isArray(value.keys)||value.keys.length<1||value.keys.length>8||!value.keys.every(validKey)||
   new Set(value.keys.map(key=>key.kid)).size!==value.keys.length)return null;
  const key=await crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  const frame=encode.encode("DJC-WATCH-EDGE-CUSTODY-LEASE-V1\n"+body);
  if(!await crypto.subtle.verify(ecdsa,key,signature,frame)||!currentPermit(value.permit,clock()))return null;
  return Object.freeze({permit:Object.freeze({...value.permit}),keys:Object.freeze(value.keys.map(key=>Object.freeze({...key})))});
 }catch{return null;}
}

interface PrivateLeaseSource { currentWatchEdgeLease():Promise<unknown>; }
export function createWatchEdgeCustodian(trustSpki:unknown,source:PrivateLeaseSource|undefined) {
 async function current(){
  if(!source||typeof trustSpki!=="string")return null;
  try{return await verifyWatchEdgeCustodyLease(await source.currentWatchEdgeLease(),trustSpki);}
  catch{return null;}
 }
 return Object.freeze({
  async readWatchEdgePermit(){return (await current())?.permit??null;},
  async readWatchEdgeAccessKey(generation:string,kid:string) {
   if(!matches(generation,digest)||!matches(kid,label))return null;
   const lease=await current();
   if(lease?.permit.generation!==generation)return null;
   return lease.keys.find(key=>key.kid===kid)??null;
  },
 });
}

/** Real cryptography; synthetic issuer, provider key and current lease only. */
import assert from "node:assert/strict";
import {test} from "node:test";
import {build} from "esbuild";

const compiled=await build({entryPoints:["src/watch-lifecycle/shared-watch-edge-custody.ts"],
 bundle:true,format:"esm",target:"es2024",write:false});
const {verifyWatchEdgeCustodyLease,createWatchEdgeCustodian}=await import("data:text/javascript;base64,"+
 Buffer.from(compiled.outputFiles[0].contents).toString("base64"));
const signer=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
const other=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
const rsa=await crypto.subtle.generateKey({name:"RSASSA-PKCS1-v1_5",modulusLength:2048,
 publicExponent:Uint8Array.of(1,0,1),hash:"SHA-256"},false,["sign","verify"]);
const spki=Buffer.from(await crypto.subtle.exportKey("spki",signer.publicKey)).toString("base64url");
const jwtKey=await crypto.subtle.exportKey("jwk",rsa.publicKey);
const key={kty:"RSA",alg:"RS256",use:"sig",kid:"synthetic-current",n:jwtKey.n,e:jwtKey.e};
const canonical=(value)=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?
 Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])])):value;
const body=()=>{ const now=Date.now(); return {
 kind:"watch_machine_edge_custody_lease_v1",
 permit:{issuer:"https://custody-fixture.cloudflareaccess.com",audience:"a".repeat(64),
  bridgeServiceIdentity:"b".repeat(32)+".access",generation:"c".repeat(64),
  endpoint:"https://watch-machine-edge.djconnect.dev/v1/watch/moments/machine",
  observedAtMs:now,expiresAtMs:now+12_000},
 keys:[key],
};};
const signed=async(value,keyPair=signer)=>{
 const text=JSON.stringify(canonical(value));
 const signature=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},keyPair.privateKey,
  Buffer.from("DJC-WATCH-EDGE-CUSTODY-LEASE-V1\n"+text));
 return {payload:Buffer.from(text).toString("base64url"),signature:Buffer.from(signature).toString("base64url")};
};

test("current independently signed lease supplies exact permit and key only",async()=>{
 const value=body(), envelope=await signed(value);
 const selected=await verifyWatchEdgeCustodyLease(envelope,spki);
 assert.deepEqual(selected?.permit,value.permit);
 assert.deepEqual(selected?.keys,[key]);
 const custodian=createWatchEdgeCustodian(spki,{currentWatchEdgeLease:async()=>envelope});
 assert.deepEqual(await custodian.readWatchEdgePermit(),value.permit);
 assert.deepEqual(await custodian.readWatchEdgeAccessKey(value.permit.generation,key.kid),key);
 assert.equal(await custodian.readWatchEdgeAccessKey("f".repeat(64),key.kid),null);
 assert.equal(await custodian.readWatchEdgeAccessKey(value.permit.generation,"legacy-key"),null);
});

test("rejects foreign signature, public fallback, duplicate key and extended lease",async()=>{
 const value=body();
 for(const envelope of [
  await signed(value,other),
  await signed({...value,permit:{...value.permit,endpoint:"https://api.djconnect.dev/v1/watch/moments/machine"}}),
  await signed({...value,keys:[key,key]}),
  await signed({...value,permit:{...value.permit,expiresAtMs:Date.now()+60_000}}),
 ])assert.equal(await verifyWatchEdgeCustodyLease(envelope,spki),null);
 const correct=await signed(value);
 assert.equal(await verifyWatchEdgeCustodyLease(correct,undefined),null);
 assert.equal(await verifyWatchEdgeCustodyLease(correct,spki,()=>value.permit.expiresAtMs),null);
});

test("wrong generation after revocation cannot read key from new permit",async()=>{
 const first=body();
 let lease=await signed(first);
 const custody=createWatchEdgeCustodian(spki,{currentWatchEdgeLease:async()=>lease});
 assert.deepEqual(await custody.readWatchEdgePermit(),first.permit);
 const next=body();
 next.permit.generation="d".repeat(64);
 lease=await signed(next);
 assert.equal(await custody.readWatchEdgeAccessKey(first.permit.generation,key.kid),null);
 lease=null;
 assert.equal(await custody.readWatchEdgePermit(),null);
});

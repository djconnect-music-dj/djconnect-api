import {createExecutionContext,env} from "cloudflare:test";
import {expect,it,vi} from "vitest";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import releaseSchema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import pairSchema from "../migrations/0027_native_paired_transport.sql?raw";
import renewalSchema from "../migrations/0036_paired_transport_apple_status.sql?raw";
import worker from "../src/index";
import {base64Encode,base64Url,sha256Hex} from "../src/crypto";
import {canonical} from "../src/surface-push/wire";
import {pairedTransportPrefix,pairedTransportRestoreBytes,pairedTransportSigningBytes} from "../src/native-push/paired-transport";
import {issueInstallToken} from "../src/repositories/installTokens";

const signed = vi.hoisted(()=>({build:"",calls:0}));
vi.mock("../coordinator/host-app-wake-receiving/native-apple-evidence.mjs",async original=>{
 const actual=await original<typeof import("../coordinator/host-app-wake-receiving/native-apple-evidence.mjs")>();
 return {...actual,async verifyAppleAttestationEvidence(attestation: Uint8Array){
  signed.calls++;
  if (attestation.length !== 1 || attestation[0] !== 0) return null;
  // Only Apple's external verification is modeled. The real production handler,
  // both state tables, Core signature, build pin, and receipt write are exercised.
  return {bundle_version:signed.build,public_key_spki_b64:"fixture-modeled-apple-key",
   launch_validation_category_b64:"AwAAAA==",expires:Date.now()+60_000,statusExpiresAt:Date.now()+60_000,
   receiptCertificates:{issuer_b64:"AA==",signer_b64:"AA=="}};
 }};
});

it("promotes a neutral pair via the root only for the exact build returned by the signed evidence verifier",async()=>{
 for(const schema of [installSchema,releaseSchema,pairSchema,renewalSchema])
  for(const sql of schema.replace(/^--.*$/gm,"").split(";").map(value=>value.trim()).filter(Boolean))
   await env.DB.prepare(sql).run();
 const build="90112";
 const document=canonical({schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
  signed_team_id:"ZEML4LPXH4",signed_bundle_build:build,candidate_sha:"c".repeat(40),signed_artifact_sha256:"d".repeat(64),
  distribution:"development",aps_environment_entitlement:"development",app_attest_environment_entitlement:"development",device_families:[2]});
 const receiptDigest=await sha256Hex(document);
 await env.DB.prepare("INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
  .bind("201","1","c".repeat(40),"dev.djconnect.ios",build,"ZEML4LPXH4","development","sandbox","d".repeat(64),receiptDigest,document,0,1).run();
 const credential=await issueInstallToken(env.DB,{ha_install_id:"selected-ha"});
 const core=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
 const spki=await crypto.subtle.exportKey("spki",core.publicKey);
 const original={version:1,operation_id:"selected-neutral",pairing_generation:"stable-pairing",pair_binding:"a".repeat(64),
  owner_binding:"b".repeat(64),device_binding:"c".repeat(64),client_type:"ios",apns_environment:"sandbox",
  core_key_thumbprint:new Uint8Array(await crypto.subtle.digest("SHA-256",spki)).toHex()};
 const workerEnv={...env,NATIVE_PAIRED_TRANSPORT_ENABLED:"1"};
 const send=(action:string,body:unknown,restoreReceipt?:string)=>worker.fetch(new Request("https://api.djconnect.dev"+pairedTransportPrefix+action,
  {method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json",
   ...(restoreReceipt === undefined ? {} : {"X-DJConnect-Paired-Transport-Restore-Receipt": restoreReceipt})},body:canonical(body)}),
  workerEnv,createExecutionContext());
 const challenge=await send("challenge",original);
 expect(challenge.status).toBe(200);
 const data=pairedTransportSigningBytes(await challenge.json(),original);
 const request={version:1,operation_id:original.operation_id,core_public_key_spki_b64:base64Encode(spki),
  core_signature_b64url:base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},core.privateKey,data)),
  apple_proof:{key_id_b64:base64Encode(new Uint8Array(32).fill(3)),proof_b64:"AA=="}};
 signed.build="90999";
 expect((await send("register",request)).status).toBe(503);
 expect(await env.DB.prepare("SELECT receipt_json FROM native_paired_transport_originals").first()).toEqual({receipt_json:null});
 signed.build=build;
 const response=await send("register",request);
 expect(response.status).toBe(200);
 expect(await response.json()).toMatchObject({state:"registered",audience:"djconnect-installation-paired-transport",install_credential_id:credential.id});
 expect(await env.DB.prepare("SELECT distribution_receipt_sha256 FROM native_paired_transport_originals").first())
  .toEqual({distribution_receipt_sha256:receiptDigest});
 expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM native_paired_transport_apple_status").first()).toEqual({n:1});
 expect(signed.calls).toBe(2);
 const originalReceipt = await env.DB.prepare("SELECT receipt_json FROM native_paired_transport_originals").first<{receipt_json:string}>();
 await env.DB.prepare("DELETE FROM native_paired_transport_apple_status").run();
 await env.DB.prepare("UPDATE native_paired_transport_originals SET evidence_expires_at_ms=?").bind(Date.now()-1).run();
 const path = "restore-evidence";
 expect((await send(path,request)).status).toBe(403);
 const restore = async (appleProof:typeof request.apple_proof) => ({...request,apple_proof:appleProof,
  core_signature_b64url:base64Url(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},core.privateKey,
   pairedTransportRestoreBytes(original.operation_id,original.pair_binding,await sha256Hex(canonical(appleProof)))))});
 expect((await send(path,await restore({...request.apple_proof,key_id_b64:base64Encode(new Uint8Array(32).fill(4))}))).status).toBe(403);
 const expected = {version:1,state:"retained",receipt:JSON.parse(originalReceipt!.receipt_json)};
 expect(await (await send(path,await restore(request.apple_proof),"1")).json()).toEqual(expected);
 expect(await env.DB.prepare("SELECT first_receipt_json FROM native_paired_transport_apple_status").first())
  .toEqual({first_receipt_json:originalReceipt?.receipt_json});
 expect(await (await send(path,await restore(request.apple_proof))).json()).toEqual({version:1,state:"retained"});
 expect(await (await send(path,await restore(request.apple_proof),"1, 1")).json()).toEqual({version:1,state:"retained"});
 expect(signed.calls).toBe(3);
 const forged = await send(path,await restore({...request.apple_proof,proof_b64:"AQ=="}),"1");
 expect(forged.status).toBe(403);
 expect(await forged.json()).not.toHaveProperty("receipt");
 const stale = Date.now()-1;
 await env.DB.prepare("UPDATE native_paired_transport_originals SET evidence_expires_at_ms=?").bind(stale).run();
 expect(await (await send(path,await restore(request.apple_proof),"1")).json()).toEqual(expected);
 expect(await env.DB.prepare("SELECT evidence_expires_at_ms FROM native_paired_transport_originals").first())
  .toEqual({evidence_expires_at_ms:stale});
 expect(signed.calls).toBe(5);
});

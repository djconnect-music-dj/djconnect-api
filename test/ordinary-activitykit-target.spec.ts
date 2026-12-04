import cbor from "cbor";
import * as pki from "pkijs";
import {env} from "cloudflare:test";
import {beforeAll,expect,it} from "vitest";
import installSchema from "../migrations/0002_install_tokens.sql?raw";
import distributionSchema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import pairSchema from "../src/native-push/paired-transport.sql?raw";
import targetSchema from "../src/live-activity/ordinary-target.sql?raw";
import {base64Encode,base64Url,sha256Hex} from "../src/crypto";
import {issueInstallToken} from "../src/repositories/installTokens";
import {unseal} from "../src/surface-push/crypto";
import {canonical} from "../src/surface-push/wire";
import {activityTargetTokenAAD,createOrdinaryActivityTargetHttp} from "../src/live-activity/ordinary-target";
import {ACTIVITY_TARGET_PREFIX,ACTIVITY_ROLE,activityTargetSigningBytes,type ActivityTargetChallenge,
 type ActivityTargetOriginal} from "../src/live-activity/ordinary-target-wire";

const signing = {name:"ECDSA",hash:"SHA-256"};
const keyType = {name:"ECDSA",namedCurve:"P-256"};
const issueKey = ()=>crypto.subtle.generateKey(keyType,true,["sign","verify"]);
const digest = async (value:Uint8Array<ArrayBuffer>|ArrayBuffer)=>new Uint8Array(await crypto.subtle.digest("SHA-256",value));
const spki = async (key:CryptoKey)=>base64Encode(await crypto.subtle.exportKey("spki",key));
const keyID = async (key:CryptoKey)=>base64Encode(await digest(await crypto.subtle.exportKey("raw",key)));

async function assertion(key:CryptoKey,transcript:Uint8Array<ArrayBuffer>,counter:number,build:string,category:number) {
 const props = cbor.encode(new Map<string,unknown>([["apple_bundle_version_01",build],
  ["apple_validation_category_01",Buffer.from([category,0,0,0])]]));
 const auth = new Uint8Array(37+props.length);
 auth.set(await digest(new TextEncoder().encode("ZEML4LPXH4.dev.djconnect.ios")));
 auth[32]=0xc0;
 new DataView(auth.buffer).setUint32(33,counter,false);
 auth.set(props,37);
 const combined=new Uint8Array(auth.length+32);
 combined.set(auth);
 combined.set(await digest(transcript),auth.length);
 const sig=await crypto.subtle.sign(signing,key,await digest(combined));
 return base64Encode(cbor.encode(new Map([["signature",Buffer.from(pki.createCMSECDSASignature(sig))],
  ["authenticatorData",Buffer.from(auth)]])));
}

beforeAll(async ()=>{
 for (const sql of [installSchema,pairSchema,distributionSchema,targetSchema])
  for (const statement of sql.replace(/^--.*$/gm,"").split(";").map(value=>value.trim()).filter(Boolean))
   await env.DB.prepare(statement).run();
});
it.each(["sandbox","production"] as const)("registers and rotates one Activity target across verified %s builds", async environment=>{
 const entitlement = environment==="sandbox" ? "development" : "production";
 const distribution = environment==="sandbox" ? "development" : "testflight";
 const [core,role,apple] = await Promise.all([issueKey(),issueKey(),issueKey()]);
 const credential=await issueInstallToken(env.DB,{ha_install_id:"selected-ha"});
 const pair = {owner_binding:"a".repeat(64),device_binding:"b".repeat(64),client_type:"ios",apns_environment:environment,
  pairing_generation:"stable-paired-generation",core_key_thumbprint:(await digest(await crypto.subtle.exportKey("spki",core.publicKey))).toHex()};
 const transport="selected-transport";
 const evidenceExpires=Date.now()+60_000;
 const receipt={version:1,state:"registered",audience:"djconnect-installation-paired-transport",operation_id:transport,
  install_credential_id:credential.id,ha_install_id:"selected-ha",evidence_expires_at_ms:evidenceExpires,...pair};
 const appleID=await keyID(apple.publicKey);
 await env.DB.prepare(`INSERT INTO native_paired_transport_originals(credential_id,credential_hash,ha_install_id,operation_id,
  pairing_generation,pair_binding,original_json,challenge_json,challenge_expires_at_ms,core_public_spki,apple_key_sha256,
  receipt_json,evidence_expires_at_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
  .bind(credential.id,credential.tokenHash,"selected-ha",transport,pair.pairing_generation,"c".repeat(64),canonical(pair),
   "{}",evidenceExpires,await spki(core.publicKey),await sha256Hex(appleID),canonical(receipt),evidenceExpires).run();
 for (const build of ["91001","91002"]) {
  const evidence={schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:"dev.djconnect.ios",
   signed_bundle_build:build,signed_team_id:"ZEML4LPXH4",candidate_sha:"d".repeat(40),signed_artifact_sha256:"e".repeat(64),
   distribution,aps_environment_entitlement:entitlement,app_attest_environment_entitlement:entitlement,device_families:[1,2]};
  const body=canonical(evidence);
  await env.DB.prepare("INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)")
   .bind((environment==="sandbox"?"1":"2")+build,"1",evidence.candidate_sha,evidence.signed_bundle_id,build,evidence.signed_team_id,evidence.distribution,
    environment,evidence.signed_artifact_sha256,await sha256Hex(body),body,1,1).run();
 }
 const attributes=new TextEncoder().encode('{"presentationID":"actual-local-presentation"}');
 const now=Date.now();
 const original:ActivityTargetOriginal={version:1,token_role:ACTIVITY_ROLE,transport_operation_id:transport,
  operation_id:crypto.randomUUID(),role_core_key_thumbprint:(await digest(await crypto.subtle.exportKey("spki",role.publicKey))).toHex(),
  platform:"ipados",apns_environment:environment,owner_binding_sha256:pair.owner_binding,device_binding_sha256:pair.device_binding,
  source_binding_sha256:"1".repeat(64),session_binding_sha256:"2".repeat(64),consent_generation:crypto.randomUUID(),
  original_authorize_request_sha256:"3".repeat(64),activity_id:"actual-ActivityKit.id",presentation_id:"actual-local-presentation",
  presentation_generation:"presentation-gen",attributes_utf8_sha256:(await digest(attributes)).toHex(),
  native_token_sha256:(await digest(new Uint8Array(32).fill(17))).toHex(),expected_registration_operation_id:null,
  issued_at_ms:now,expires_at_ms:now+10_000,original_activity_expires_at_ms:now+50_000};
 const encryption=base64Encode(new Uint8Array(32).fill(23));
 const endpoint=createOrdinaryActivityTargetHttp(env.DB,()=>encryption,()=>true);
 const send=(route:string,input:unknown)=>endpoint(new Request("https://api.djconnect.dev"+ACTIVITY_TARGET_PREFIX+route,
  {method:"POST",headers:{authorization:"Bearer "+credential.token,"content-type":"application/json"},body:canonical(input)}));
 async function makeProof(source:ActivityTargetOriginal,counter:number,build:string,token:string,first:boolean) {
  const res=(await send("challenge",source))!;
  expect(res.status).toBe(200);
  const challenge=await res.json<ActivityTargetChallenge>();
  expect(challenge.first_role).toBe(first);
  const data=activityTargetSigningBytes(challenge,source,"activity_role_and_device");
  return {version:1,challenge_id:challenge.challenge_id,original:source,role_core_public_key_spki_b64:await spki(role.publicKey),
   role_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,role.privateKey,data)),
   apple_proof:{key_id_b64:appleID,public_key_spki_b64:await spki(apple.publicKey),assertion_b64:await assertion(apple.privateKey,data,counter,build,environment==="sandbox"?3:2),
    bundle_version:build},attributes_utf8_b64u:base64Url(attributes.buffer),apns_token:token,...(first?{
    neutral_core_signature_b64url:base64Url(await crypto.subtle.sign(signing,core.privateKey,
     activityTargetSigningBytes(challenge,source,"first_role_transport_possession")))}:{})};
 }
 expect((await send("challenge",{...original,token_role:"host_app_wake"}))?.status).toBe(503);
 expect((await send("challenge",{...original,owner_binding_sha256:"9".repeat(64)}))?.status).toBe(503);
 const first=await makeProof(original,1,"91001","11".repeat(32),true);
 expect((await send("confirm",{...first,neutral_core_signature_b64url:first.role_core_signature_b64url}))?.status).toBe(503);
 expect((await send("confirm",{...first,apns_token:"22".repeat(32)}))?.status).toBe(503);
 const absentRelease = await makeProof({...original,operation_id:crypto.randomUUID()},1,"91999","11".repeat(32),true);
 expect((await send("confirm",absentRelease))?.status).toBe(503);
 const registered=(await Promise.all([send("confirm",first),send("confirm",first)])).map(result=>result?.status);
 expect(registered.sort()).toEqual([200,503]);

 const rotated:ActivityTargetOriginal={...original,operation_id:crypto.randomUUID(),expected_registration_operation_id:original.operation_id,
  native_token_sha256:(await digest(new Uint8Array(32).fill(34))).toHex()};
 const update=await makeProof(rotated,2,"91002","22".repeat(32),false);
 const success=(await send("confirm",update))!;
 expect(success.status).toBe(200);
 expect(await success.json()).toMatchObject({state:"registered",token_role:ACTIVITY_ROLE,activity_id:original.activity_id,
  registration_operation_id:rotated.operation_id,expires_at_ms:original.original_activity_expires_at_ms});
 expect((await send("confirm",update))?.status).toBe(503);
 const row=(await env.DB.prepare("SELECT original_json,token_ciphertext,token_nonce FROM ordinary_activity_targets WHERE credential_id=?").bind(credential.id)
  .first<{original_json:string;token_ciphertext:string;token_nonce:string}>())!;
 expect(row.token_ciphertext).not.toContain("22".repeat(32));
 expect(await unseal(row.token_ciphertext,row.token_nonce,encryption,activityTargetTokenAAD(credential.id,row.original_json))).toBe("22".repeat(32));
 expect(await env.DB.prepare("SELECT apple_counter FROM ordinary_activity_roles WHERE credential_id=?").bind(credential.id).first()).toEqual({apple_counter:2});
});

import {beforeEach,expect,it,vi} from "vitest";
import {base64Encode,base64Url} from "../src/crypto";
import {verifyWatchAskOwnerProof,watchAskOwnerStatusSigningBytes,WATCH_ASK_OWNER_AUDIENCE,WATCH_ASK_OWNER_ROLE,
 type WatchAskStatusScope,type WatchAskStatusEnvelope,type CurrentWatchAskOwner} from "../src/native-push/watch-ask-owner-proof";

const scope:WatchAskStatusScope={installation:"fixture-ha-a",credential_id:"fixture-credential",credential_hash:"1".repeat(64),
 watch_device_id:"djconnect-watchos-AB1234CD5678",registration_id:"same-receipt",realm:"sandbox",native_recipient_sha256:"6".repeat(64),ha_user_hash:"2".repeat(64),
 pair_binding:"3".repeat(64),pair_generation:"fixture-generation",profile_binding:"4".repeat(32),consent_revision:1};
const algorithm={name:"ECDSA",namedCurve:"P-256"}, timing={name:"ECDSA",hash:"SHA-256"};
const nonce=base64Url(Uint8Array.from({length:32},(_,i)=>i).buffer);
let at=10_000, revoked=false, key:CryptoKeyPair, binding:CurrentWatchAskOwner;
let controller:AbortController;
beforeEach(async()=>{
 at=10_000;revoked=false;controller=new AbortController();
 key=await crypto.subtle.generateKey(algorithm,true,["sign","verify"]);
 const spki=await crypto.subtle.exportKey("spki",key.publicKey);
 binding={role:WATCH_ASK_OWNER_ROLE,scope,issuer_generation:7,public_spki_b64:base64Encode(spki),
  public_spki_sha256:new Uint8Array(await crypto.subtle.digest("SHA-256",spki)).toHex(),expires_at_ms:15_000,
  assertCurrent(){if(revoked)throw Error("fixture_revoked");}};
});
async function signed(more:Partial<WatchAskStatusEnvelope>={},privateKey=key.privateKey) {
 const proof={contract_version:1 as const,role:WATCH_ASK_OWNER_ROLE,audience:WATCH_ASK_OWNER_AUDIENCE,
  scope,issuer_generation:7,nonce,issued_at_ms:at,expires_at_ms:at+2_000,...more};
 const signature=await crypto.subtle.sign(timing,privateKey,watchAskOwnerStatusSigningBytes(proof));
 return {...proof,signature:base64Url(signature)};
}
const lookup=()=>vi.fn(async()=>binding);
const verify=(proof:unknown,changes:Partial<Parameters<typeof verifyWatchAskOwnerProof>[0]>={})=>
 verifyWatchAskOwnerProof({scope,challengeNonce:nonce,proof,signal:controller.signal,authority:{capture:lookup()},now:()=>at,...changes});

it("accepts only current correctly signed Watch Ask DJ scope and checks authority again for the D1 answer",async()=>{
 const capture=lookup(), proof=await signed();
 const valid=await verify(proof,{authority:{capture}});
 expect(capture).toHaveBeenCalledOnce();
 expect(capture.mock.calls).toHaveLength(1);
 expect(valid).not.toBeNull();
 valid!.assertCurrent();
 revoked=true;
 expect(()=>valid!.assertCurrent()).toThrow();
 expect(await verify(proof)).toBeNull();
});

it("does not accept absent issuer, key supplied by caller, wrong key pin, or wrong role authority",async()=>{
 const proof=await signed();
 expect(await verify(proof,{authority:undefined})).toBeNull();
 expect(await verify({...proof,key:binding.public_spki_b64})).toBeNull();
 const other=await crypto.subtle.generateKey(algorithm,true,["sign","verify"]);
 expect(await verify(await signed({},other.privateKey))).toBeNull();
 const capture=(facts:CurrentWatchAskOwner)=>({capture:async()=>facts});
 expect(await verify(proof,{authority:capture({...binding,public_spki_sha256:"6".repeat(64)})})).toBeNull();
 expect(await verify(proof,{authority:capture({...binding,role:"watch_moment_alert" as typeof WATCH_ASK_OWNER_ROLE})})).toBeNull();
});

it("rejects correctly signed wrong scope, nonce, role, audience, issuer generation and invalid times",async()=>{
 for(const changed of [{installation:"other-ha"}, {credential_id:"other-credential"}, {credential_hash:"7".repeat(64)},
  {registration_id:"other-receipt"}, {realm:"production" as const}, {native_recipient_sha256:"7".repeat(64)}, {ha_user_hash:"7".repeat(64)}, {pair_binding:"7".repeat(64)},
  {pair_generation:"other-pair"}, {watch_device_id:"djconnect-watchos-MNOPQRSTUVWX"},
  {profile_binding:"7".repeat(32)}, {consent_revision:2}]){
  const capture=lookup();
  expect(await verify(await signed({scope:{...scope,...changed}}),{authority:{capture}})).toBeNull();
  expect(capture).not.toHaveBeenCalled();
 }
 for(const changed of [{nonce:"B".repeat(43)},{issuer_generation:8},{issued_at_ms:at+1},{expires_at_ms:at+5_001},
  {expires_at_ms:at},{role:"watch_smart_stack" as typeof WATCH_ASK_OWNER_ROLE},
  {audience:"relay-moments" as typeof WATCH_ASK_OWNER_AUDIENCE}]){
  expect(await verify(await signed(changed))).toBeNull();
 }
});

it("fails closed on independently changed owner/generation, abort, and clock rollback even with valid signature",async()=>{
 const proof=await signed();
 expect(await verify(proof,{authority:{capture:async()=>({...binding,scope:{...scope,consent_revision:2}})}})).toBeNull();
 expect(await verify(proof,{authority:{capture:async()=>({...binding,issuer_generation:8})}})).toBeNull();
 const lease=await verify(proof);
 expect(lease).not.toBeNull();
 at-=1;
 expect(()=>lease!.assertCurrent()).toThrow();
 at+=1;
 controller.abort();
 expect(()=>lease!.assertCurrent()).toThrow();
 expect(await verify(proof)).toBeNull();
});

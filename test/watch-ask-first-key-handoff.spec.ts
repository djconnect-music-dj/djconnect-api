import {env} from "cloudflare:test";
import {expect, beforeEach, it, vi} from "vitest";
import {base64Encode} from "../src/crypto";
import {retainWatchAskFirstKey,watchAskFirstKeyClientData,watchAskFirstKeyClientDataHash,WATCH_ASK_FIRST_KEY,WATCH_ASK_RELEASE_ROLE,
 type AskFirstKeyAuthority,type AskFirstKeyPorts} from "../src/native-push/watch-ask-first-key-handoff";

const algorithm={name:"ECDSA",namedCurve:"P-256"}, timing={name:"ECDSA",hash:"SHA-256"};
const d=(n:string)=>n.repeat(64), now=()=>10_000;
const at=()=>new AbortController().signal;
let grant:AskFirstKeyAuthority, ports:AskFirstKeyPorts, input:unknown, active=true, keyDigest:string;
let calls:ReturnType<typeof vi.fn>;
const scope={purpose:WATCH_ASK_FIRST_KEY,pairingEpoch:"pair-a",ownerReceiptDigest:d("2"),
 askConsentRevision:1,nativeRegistrationDigest:d("3"),protectedReleaseDigest:d("4")} as const;

beforeEach(async()=>{
 active=true;
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS fixture_watch_ask_first_key (operation TEXT PRIMARY KEY, challenge TEXT UNIQUE NOT NULL, state TEXT NOT NULL, key_digest TEXT UNIQUE)").run();
 await env.DB.prepare("DELETE FROM fixture_watch_ask_first_key").run();
 const [recipient,syntheticIssuer]=await Promise.all([
  crypto.subtle.generateKey(algorithm,true,["sign","verify"]),crypto.subtle.generateKey(algorithm,true,["sign","verify"]),
 ]);
 const spki=await crypto.subtle.exportKey("spki",recipient.publicKey);
 const raw=await crypto.subtle.exportKey("raw",recipient.publicKey) as ArrayBuffer;
 keyDigest=new Uint8Array(await crypto.subtle.digest("SHA-256",spki)).toHex();
 const keyID=base64Encode(await crypto.subtle.digest("SHA-256",raw));
 grant={scope,owner:{installation:"ha-a",credential_id:"credential-a",credential_hash:d("1"),
  watch_device_id:"djconnect-watchos-AB1234CD5678",registration_id:"registration-a",realm:"sandbox",
  native_recipient_sha256:scope.nativeRegistrationDigest,ha_user_hash:d("2"),pair_binding:d("3"),
  pair_generation:"pair-a",profile_binding:"4".repeat(32),consent_revision:1},
  releaseRole:WATCH_ASK_RELEASE_ROLE,appIdentifier:"ZEML4LPXH4.dev.djconnect.ios.watch",
  signedBuild:"40590",apsRealm:"sandbox",appAttestRealm:"production",launchCategory:"AwAAAA==",
  operation:"protected-first-grant",challengeNonce:base64Encode(new Uint8Array(32).fill(5)),
  issuedAt:9_999,expiresAt:14_999,authorityExpiresAt:17_000,reservedOtherRoleSPKIs:[],
  assertCurrent(){if(!active)throw Error("fixture_owner_or_consent_no_longer_current");}};
 // The real Apple verifier isn't invoked. The stub uses a real software
 // signature over the exact modeled clientData, not caller verification flags.
 const signature=await crypto.subtle.sign(timing,syntheticIssuer.privateKey,watchAskFirstKeyClientData(grant));
 input={scope,operation:grant.operation,keyID,attestation_b64:base64Encode(signature)};
 calls=vi.fn();
 ports={capture:async op=>op===grant.operation?grant:null,
  async reserveOnce(operation,challenge,fence){
   fence();
   const x=await env.DB.prepare("INSERT OR IGNORE INTO fixture_watch_ask_first_key VALUES(?,?,'spent',NULL)")
    .bind(operation,challenge).run();
   return x.meta.changes===1;
  },
  async verifyApple(raw,clientData,claimedKeyID,policy,expires){
   calls();
   expect(policy).toEqual({profile:"host_wake_apple_properties_attestation_v2",app_identifier:grant.appIdentifier,
    bundle_version:grant.signedBuild,app_attest_environment:grant.appAttestRealm,launch_validation_category_b64:grant.launchCategory});
   expect(expires).toBe(grant.expiresAt);
   if(claimedKeyID!==keyID||
    !await crypto.subtle.verify(timing,syntheticIssuer.publicKey,raw,clientData))return null;
   return {scope:"APPLE_ATTESTATION_AND_RECEIPT_CRYPTO_STATUS_ONLY_NO_ENROLLMENT",bundle_version:grant.signedBuild,
    launch_validation_category_b64:grant.launchCategory,public_key_spki_b64:base64Encode(spki),expires:20_000,statusExpiresAt:18_000};
  },
  async retainOnce(receipt,fence){
   fence();
   const x=await env.DB.prepare("UPDATE fixture_watch_ask_first_key SET state='retained',key_digest=? WHERE operation=? AND challenge=? AND state='spent'")
    .bind(receipt.apple_key_spki_sha256,receipt.operation,receipt.challenge_sha256).run();
   return x.meta.changes===1;
  }};
});

it("consumes one exact grant under concurrency and retains only exact protected role data, never a delivery grant",async()=>{
 const expectedHash=new Uint8Array(await watchAskFirstKeyClientDataHash(grant)).toHex();
 const [a,b]=await Promise.all([retainWatchAskFirstKey(input,at(),ports,now),retainWatchAskFirstKey(input,at(),ports,now)]);
 const won=a??b;
 expect([a,b].filter(Boolean)).toHaveLength(1);
 expect(won).toMatchObject({kind:"watch_ask_dj_protected_first_key_receipt_v1",purpose:WATCH_ASK_FIRST_KEY,
  operation:grant.operation,application_scope:scope,owner:grant.owner,signed_build:"40590",challenge_sha256:expectedHash,
  apple_key_spki_sha256:keyDigest,aps_realm:"sandbox",app_attest_realm:"production",expires_at_ms:17_000});
 expect(calls).toHaveBeenCalledOnce();
 expect(await retainWatchAskFirstKey(input,at(),ports,now)).toBeNull();
 expect(calls).toHaveBeenCalledOnce();
});

it("fails closed before verifier on no port, client truth flag, wrong issue scope, recipient, realm, role or expiry",async()=>{
 expect(await retainWatchAskFirstKey(input,at(),undefined,now)).toBeNull();
 expect(await retainWatchAskFirstKey({...input as object,appleVerified:true},at(),ports,now)).toBeNull();
 const original=grant;
 for(const wrong of [{releaseRole:"watch_moment_alert" as typeof WATCH_ASK_RELEASE_ROLE},
   {owner:{...original.owner,native_recipient_sha256:d("9")}},
   {owner:{...original.owner,pair_generation:"another-pair"}},
   {owner:{...original.owner,consent_revision:2}},
   {owner:{...original.owner,realm:"production" as const}},{expiresAt:now()}]){
  grant={...original,...wrong};
  expect(await retainWatchAskFirstKey(input,at(),ports,now)).toBeNull();
 }
 expect(calls).not.toHaveBeenCalled();
 expect(await env.DB.prepare("SELECT count(*) n FROM fixture_watch_ask_first_key").first("n")).toBe(0);
});

it("does not re-use an attestation from a different challenge, and a spent failed attempt cannot be retried",async()=>{
 grant={...grant,challengeNonce:base64Encode(new Uint8Array(32).fill(9))};
 expect(await retainWatchAskFirstKey(input,at(),ports,now)).toBeNull();
 expect(await retainWatchAskFirstKey(input,at(),ports,now)).toBeNull();
 expect(calls).toHaveBeenCalledOnce();
 expect(await env.DB.prepare("SELECT state FROM fixture_watch_ask_first_key").first("state")).toBe("spent");
});

it("rejects prior status/Core/Moments key custody and revocation during Apple verification",async()=>{
 grant={...grant,reservedOtherRoleSPKIs:[keyDigest]};
 expect(await retainWatchAskFirstKey(input,at(),ports,now)).toBeNull();
 expect(await env.DB.prepare("SELECT state FROM fixture_watch_ask_first_key").first("state")).toBe("spent");
 await env.DB.prepare("DELETE FROM fixture_watch_ask_first_key").run();
 grant={...grant,reservedOtherRoleSPKIs:[]};
 const didVerify=ports.verifyApple;
 const revoked={...ports,async verifyApple(...args:Parameters<AskFirstKeyPorts["verifyApple"]>){
  const answer=await didVerify(...args);active=false;return answer;
 }};
 expect(await retainWatchAskFirstKey(input,at(),revoked,now)).toBeNull();
 expect(await env.DB.prepare("SELECT state FROM fixture_watch_ask_first_key").first("state")).toBe("spent");
});

import {beforeAll,describe,expect,it,vi} from "vitest";
import appleGolden from "./fixtures/watch-moment-native-original-v1.json";
import * as apple from "../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import {base64Url,sha256Hex} from "../src/crypto";
import {canonical} from "../src/surface-push/wire";
import {readVerifiedWatchMomentRecipient,verifyWatchMomentRecipient,watchMomentFirstKeyAudience,watchMomentFirstKeySigningBytes,
 watchMomentProtectedApplePolicy,watchMomentRecipientGrantSigningBytes,type WatchMomentNativeChallenge,type ProtectedWatchMomentRelease}
 from "../src/watch-lifecycle/moment-recipient-admission";

const destination="dev.djconnect.ios.watch",apple_key=btoa("W".repeat(32)),pemAlgorithm={name:"ECDSA",hash:"SHA-256"};
let protectedIssuer:CryptoKeyPair,foreignIssuer:CryptoKeyPair;
beforeAll(async()=>{[protectedIssuer,foreignIssuer]=await Promise.all([0,1].map(()=>crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"])));});
async function fixture(realm:"sandbox"|"production"="sandbox") {
 const now=Date.now(),release:ProtectedWatchMomentRelease={platform:"watchos",bundle_id:destination,team_id:"ZEML4LPXH4",signed_build:"90111",
  distribution:realm==="sandbox"?"development":"testflight",apns_environment:realm,protected_release_receipt_sha256:"a".repeat(64)};
 const consent_revision=2,consent_operation="fresh-enable",consent_body_sha256="b".repeat(64);
 const original:WatchMomentNativeChallenge={version:1,audience:watchMomentFirstKeyAudience,operation_id:"watch-first-key",installation:"fixture-ha",
  receiver:"fixture-watch",incarnation:"fixture-pair",epoch:1,key_fingerprint:"c".repeat(64),ha_user_hash:"d".repeat(64),device_id:"djconnect-watchos-ABCDEF123456",
  registration_id:"watch-registration",apns_token_sha256:"e".repeat(64),apns_environment:realm,
  protected_release_receipt_sha256:release.protected_release_receipt_sha256,challenge_nonce:"A".repeat(43),expires_at_ms:now+60_000,
  consent_generation:await sha256Hex(canonical([consent_revision,consent_operation,consent_body_sha256])),watch_build:release.signed_build,
  app_attest_environment:realm==="sandbox"?"development":"production"};
 const proof={version:1,operation_id:original.operation_id,key_id_b64:apple_key,attestation_b64:"AA=="};
 const payload={version:1,scope:"watch_moment_alert",first_key_transcript_sha256:await sha256Hex(new TextDecoder().decode(watchMomentFirstKeySigningBytes(original))),
  apple_key_sha256:await sha256Hex(apple_key),consent_revision,consent_operation,consent_body_sha256,consent_committed_at_ms:now-1_000,
  expires_at_ms:now+5*60_000};
 const grant=async (signer=protectedIssuer.privateKey,change:Record<string,unknown>={})=>{
  const body={...payload,...change};return {payload:body,signature_b64url:base64Url(await crypto.subtle.sign(pemAlgorithm,signer,watchMomentRecipientGrantSigningBytes(body)))};
 };
 return {now,release,original,proof,grant,trust:{release,grantIssuer:protectedIssuer.publicKey,assertCurrent(){}}};
}

describe("protected Watch Moment app first-key (not WidgetKit)",()=>{
 it("pins the identical Swift Watch first-key transcript and APNs hash without granting authority",async()=>{
  const canonicalWatchBytes=watchMomentFirstKeySigningBytes(appleGolden);
  expect(await sha256Hex(new TextDecoder().decode(canonicalWatchBytes))).toBe("7707ea2d176d0c35c67ec9a1af4557a918f5156bb3b1d4b77964c0f630b0e19e");
  const token=Array.from({length:32},(_,byte)=>byte.toString(16).padStart(2,"0")).join("");
  expect(await sha256Hex(token)).toBe(appleGolden.apns_token_sha256);
 });
 it.each(["sandbox","production"] as const)("selects only the independently protected exact Apple policy in %s",async realm=>{
  const f=await fixture(realm);
  expect(watchMomentProtectedApplePolicy(f.release)).toMatchObject({app_identifier:"ZEML4LPXH4.dev.djconnect.ios.watch",
   app_attest_environment:realm==="production"?"production":"development",bundle_version:"90111",
   launch_validation_category_b64:realm==="production"?"AgAAAA==":"AwAAAA=="});
  const fake=vi.spyOn(apple,"verifyAppleAttestationEvidence").mockResolvedValue({
   scope:"APPLE_ATTESTATION_AND_RECEIPT_CRYPTO_STATUS_ONLY_NO_ENROLLMENT",launch_validation_category_b64:realm==="production"?"AgAAAA==":"AwAAAA==",
   bundle_version:"90111",public_key_spki_b64:"AA==",receipt:Uint8Array.of(0),expires:f.now+60_000,receiptCreated:f.now,
   attestationPathScope:"APPLE_APPATTEST_PROTOCOL_PATH_VALIDITY_ONLY_NO_REVOCATION_ASSERTION",
   receiptScope:"APPLE_RECEIPT_SIGNATURE_PATH_FIELDS_AND_FRESH_SIGNED_COMMON_STATUS_ONLY_NO_ENROLLMENT",
   receiptCertificates:{issuer_b64:"AA==",signer_b64:"AA=="},statusCheckedAt:f.now,statusExpiresAt:f.now+30_000,
  });
  try {
   const accepted=await verifyWatchMomentRecipient(f.original,f.proof,await f.grant(),f.trust,new AbortController().signal);
   expect(accepted).toEqual({kind:"verified_watch_moment_recipient"});
   expect(readVerifiedWatchMomentRecipient(accepted!,f.now)).toMatchObject({original:f.original,expires_at_ms:f.now+30_000});
   expect(readVerifiedWatchMomentRecipient(accepted!,f.now+30_000)).toBeNull();
   expect(readVerifiedWatchMomentRecipient({kind:"verified_watch_moment_recipient"},f.now)).toBeNull();
   expect(fake).toHaveBeenCalledExactlyOnceWith(expect.anything(),watchMomentFirstKeySigningBytes(f.original),apple_key,
    watchMomentProtectedApplePolicy(f.release),expect.anything(),expect.anything(),undefined);
  } finally {fake.mockRestore();}
 });
 it("can't use raw category, widget scope, fake ECDSA grant, altered Watch owner or relabelled realm as admission",async()=>{
  const f=await fixture(), signal=new AbortController().signal, signed=await f.grant();
  const spy=vi.spyOn(apple,"verifyAppleAttestationEvidence");
  try {
   expect(await verifyWatchMomentRecipient(f.original,f.proof,signed,undefined,signal)).toBeNull();
   expect(await verifyWatchMomentRecipient(f.original,f.proof,{enabled:true,categories:["dj_moments_v1"]},f.trust,signal)).toBeNull();
   for(const forged of [await f.grant(foreignIssuer.privateKey),await f.grant(undefined,{scope:"widget"}),
    await f.grant(undefined,{consent_revision:3}),await f.grant(undefined,{expires_at_ms:f.now-1})])
    expect(await verifyWatchMomentRecipient(f.original,f.proof,forged,f.trust,signal)).toBeNull();
   for(const change of [{app_attest_environment:"production"},{apns_environment:"production"},{watch_build:"90112"},
    {ha_user_hash:"1".repeat(64)},{apns_token_sha256:"2".repeat(64)},{receiver:"other-watch"},{device_id:"djconnect-ios-ABCDEF123456"}])
    expect(await verifyWatchMomentRecipient({...f.original,...change} as WatchMomentNativeChallenge,f.proof,signed,f.trust,signal)).toBeNull();
   expect(()=>watchMomentProtectedApplePolicy({...f.release,bundle_id:"dev.djconnect.ios"})).toThrow();
   expect(()=>watchMomentProtectedApplePolicy({...f.release,distribution:"testflight"})).toThrow();
   expect(spy).not.toHaveBeenCalled();
  } finally {spy.mockRestore();}
 });
 it("genuine Apple verification cannot be replaced with a protected signature alone",async()=>{
  const f=await fixture();
  expect(await verifyWatchMomentRecipient(f.original,f.proof,await f.grant(),f.trust,new AbortController().signal)).toBeNull();
 });
});

import {env} from "cloudflare:test";
import {beforeAll,beforeEach,expect,it} from "vitest";
import schema from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import {canonical} from "../src/surface-push/wire";
import {sha256Hex} from "../src/crypto";
import {createProjectWatchReleaseAuthority} from "../src/watch-lifecycle/project-watch-release";
import {projectReleaseProvenanceBytes} from "../src/native-push/project-release-catalog";
import {watchMomentProtectedApplePolicy} from "../src/watch-lifecycle/moment-recipient-admission";

const catalogAuthority="a".repeat(64);
const producer={repositoryId:1290093,workflowPath:".github/workflows/signed-testflight-fixture.yml",environment:"testflight-signed-fixture"};
const sigParams={name:"ECDSA",hash:"SHA-256"} as const;
const signal=()=>new AbortController().signal;
let key:CryptoKeyPair;
let active:Set<string>;
function descriptor() {
 return {schema_version:1,kind:"apple_project_push_release_v1",profile:"watch_moments_testflight",platform:"watchos",
  bundle_id:"dev.djconnect.ios.watch",team_id:"ZEML4LPXH4",build:"40589",source_sha:"a".repeat(40),
  signed_artifact_sha256:"b".repeat(64),signed_executable_sha256:"c".repeat(64),artifact_format:"sha256-ipa-v1",
  distribution:"testflight",apns_environment:"production",app_attest_environment:"production",
  app_attest_signing_shape:"production",signed_capability:"watch_moment_app_attest_v1",signed_app_attest_environment_marker:"production",roles:["watch_moments"],expires_at_ms:Date.now()+60_000};
}
const identity={...producer,runId:"92001",runAttempt:"1",artifactId:"55123",workflowArtifactDigest:"f".repeat(64)};
const sealBytes=(bound:string)=>new TextEncoder().encode(canonical(["DJC-TEST-WORKFLOW-SEAL-V1",bound,identity]));
function port(watchProfile?:"watch_moments_internal") {
 return createProjectWatchReleaseAuthority(env.DB,{producer,catalogAuthority,watchProfile,
  async verify(bound,evidence) {
   const wire=new TextDecoder().decode(bound);
   if(!await crypto.subtle.verify(sigParams,key.publicKey,evidence,sealBytes(wire)))return null;
   const [,raw]=JSON.parse(wire),d=JSON.parse(raw);
   return {...identity,kind:"verified_apple_project_release_provenance_v1",descriptorDigest:await sha256Hex(raw),
    sourceSha:d.source_sha,signedArtifactSha256:d.signed_artifact_sha256,signedExecutableSha256:d.signed_executable_sha256,
    extensionExecutableSha256:d.extension_executable_sha256??null,profile:d.profile};
  },
  captureReleaseFence(digest) {
   return active.has(digest)?()=>{if(!active.has(digest))throw Error("retired");}:null;
  },
 });
}
async function seal(raw:string,signer=key.privateKey) {
 return new Uint8Array(await crypto.subtle.sign(sigParams,signer,sealBytes(new TextDecoder().decode(projectReleaseProvenanceBytes(raw)))));
}
beforeAll(async ()=>{
 for(const sql of schema.replace(/^--.*$/gm,"").split(";").map(x=>x.trim()).filter(Boolean))await env.DB.prepare(sql).run();
});
beforeEach(async ()=>{
 await env.DB.prepare("DELETE FROM apple_project_push_releases").run();
 await env.DB.prepare("DELETE FROM apple_project_push_release_revoked_authorities").run();
 key=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
 active=new Set();
});
it("admits role-only signed workflow evidence; actual Watch owner release resolver consumes it",async ()=>{
 const resolver=port(), d=descriptor(), raw=canonical(d), digest=await sha256Hex(raw);
 expect(await resolver.readRelease(digest,signal())).toBeNull();
 expect(await resolver.admitWatchTestFlight(raw,await seal(raw),signal())).toEqual({descriptorDigest:digest});
 expect(await resolver.readRelease(digest,signal())).toBeNull(); // catalog provenance is NOT owner authority.
 active.add(digest);
 const kept=await resolver.readRelease(digest,signal());
 expect(kept?.role).toBe("watch_moment_alert");
 expect(kept?.release).toEqual({platform:"watchos",bundle_id:"dev.djconnect.ios.watch",team_id:"ZEML4LPXH4",
  signed_build:"40589",distribution:"testflight",apns_environment:"production",protected_release_receipt_sha256:digest});
 expect(kept&&watchMomentProtectedApplePolicy(kept.release)).toMatchObject({app_attest_environment:"production",launch_validation_category_b64:"AgAAAA=="});
 expect(await resolver.readRelease("0".repeat(64),signal())).toBeNull();
 active.delete(digest);
 expect(()=>kept?.assertCurrent()).toThrow();
 expect(await resolver.readRelease(digest,signal())).toBeNull();
});
it("does not accept a widget seal, cross-realm evidence, mixed roles or an untrusted signer",async ()=>{
 const resolver=port();
 const alternate=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
 const d=descriptor(), raw=canonical(d);
 await expect(resolver.admitWatchTestFlight(raw,await seal(raw,alternate.privateKey),signal())).rejects.toThrow();
 for(const change of [{roles:["watch_moments","watch_smart_stack"]},{signed_app_attest_environment_marker:"development"},
  {signed_capability:"unverified"},{apns_environment:"sandbox"},
  {app_attest_environment:"development"},{extension_bundle_id:"dev.djconnect.ios.watch.complications",extension_executable_sha256:"e".repeat(64)},
  {profile:"watch_widget_testflight",roles:["watch_smart_stack"],extension_bundle_id:"dev.djconnect.ios.watch.complications",
   extension_executable_sha256:"e".repeat(64)}]) {
  const body=canonical({...d,...change});
  await expect(resolver.admitWatchTestFlight(body,await seal(body),signal())).rejects.toThrow();
 }
});
it("fails closed for two qualifying artifacts with the same Watch build and for a revoked catalog authority",async ()=>{
 const resolver=port(), d=descriptor();
 const a=canonical(d), b=canonical({...d,signed_artifact_sha256:"0".repeat(64)});
 for(const body of [a,b]) {
  const {descriptorDigest}=await resolver.admitWatchTestFlight(body,await seal(body),signal());
  active.add(descriptorDigest);
 }
 expect(await resolver.readRelease(await sha256Hex(a),signal())).toBeNull();
 await env.DB.prepare("UPDATE apple_project_push_releases SET retired=1 WHERE descriptor_digest=?").bind(await sha256Hex(b)).run();
 expect((await resolver.readRelease(await sha256Hex(a),signal()))?.role).toBe("watch_moment_alert");
 await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities(authority) VALUES (?)").bind(catalogAuthority).run();
 expect(await resolver.readRelease(await sha256Hex(a),signal())).toBeNull();
 await expect(resolver.admitWatchTestFlight(a,await seal(a),signal())).rejects.toThrow();
});

it("binds an independently pinned development Watch to its exact signed tree without realm fallback",async ()=>{
 const resolver=port("watch_moments_internal"),production=port();
 const d={...descriptor(),profile:"watch_moments_internal",build:"6041397",distribution:"development",
  artifact_format:"djconnect-signed-app-tree-v1",apns_environment:"sandbox",app_attest_environment:"development",
  app_attest_signing_shape:"development",signed_app_attest_environment_marker:"development"};
 const raw=canonical(d),signature=await seal(raw);
 await expect(production.admitPinnedWatch(raw,signature,signal())).rejects.toThrow();
 await expect(resolver.admitWatchTestFlight(raw,signature,signal())).rejects.toThrow();
 for(const change of [descriptor(),{signed_app_attest_environment_marker:"production"},{apns_environment:"production"},
   {app_attest_environment:"production"},{distribution:"testflight"},{artifact_format:"sha256-ipa-v1"},
   {roles:["watch_smart_stack"]},{signed_capability:"other"}]){
  const body=canonical({...d,...change});
  await expect(resolver.admitPinnedWatch(body,await seal(body),signal())).rejects.toThrow();
 }
 const {descriptorDigest}=await resolver.admitPinnedWatch(raw,signature,signal());
 active.add(descriptorDigest);
 expect(await production.readRelease(descriptorDigest,signal())).toBeNull();
 const kept=await resolver.readRelease(descriptorDigest,signal());
 expect(kept?.release).toMatchObject({signed_build:d.build,distribution:"development",apns_environment:"sandbox"});
 expect(kept&&watchMomentProtectedApplePolicy(kept.release)).toMatchObject({
  app_attest_environment:"development",launch_validation_category_b64:"AwAAAA=="});
 active.delete(descriptorDigest);
 expect(()=>kept?.assertCurrent()).toThrow();
 expect(await resolver.readRelease(descriptorDigest,signal())).toBeNull();
});

import {projectMobileCatalogSQL, selectProjectMobileDistribution} from "../src/native-push/project-release-runtime";
import {env} from "cloudflare:test";
import {beforeAll,beforeEach,describe,expect,it} from "vitest";
import labSchema from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import legacySchema from "../migrations/0037_ordinary_macos_alert_distributions.sql?raw";
import {verifyProjectWidgetRole} from "../src/native-push/project-widget-role";
import {canonical} from "../src/surface-push/wire";
import {sha256Hex} from "../src/crypto";
import {projectMacAlertMeasurementFence,readProjectMacAlertReleaseByCDHash,readProjectMacWidgetReleaseByCDHash,decodeProjectReleaseDescriptor,createProtectedProjectReleaseIntake,projectReleaseProvenanceBytes,readProjectReleaseMembership,
 type ProjectReleaseProfile, type ProtectedProjectReleaseProvenance} from "../src/native-push/project-release-catalog";

const labAuthority="0".repeat(64);
const signal=()=>new AbortController().signal;
const scope={repositoryId:10001,workflowPath:".github/workflows/fixture-only.yml",environment:"fixture-only"};
const roles={
 macos_internal:{platform:"macos",bundle_id:"dev.djconnect.mac",apns_environment:"sandbox",
  app_attest_environment:"production",app_attest_signing_shape:"mac_cdhash_no_environment",
  distribution:"development",artifact_format:"djconnect-signed-app-tree-v1",roles:["moments"]},
 macos_widget_internal:{platform:"macos",bundle_id:"dev.djconnect.mac",apns_environment:"sandbox",
  app_attest_environment:"production",app_attest_signing_shape:"mac_cdhash_no_environment",
  distribution:"development",artifact_format:"djconnect-signed-app-tree-v1",roles:["widgetkit"],
  extension_bundle_id:"dev.djconnect.mac.track-insight-widget",extension_executable_sha256:"e".repeat(64)},
 ios_testflight:{platform:"ios",bundle_id:"dev.djconnect.ios",apns_environment:"production",
  app_attest_environment:"production",app_attest_signing_shape:"production",
  distribution:"testflight",artifact_format:"sha256-ipa-v1",roles:["live_activity","moments"]},
 ios_internal:{platform:"ipados",bundle_id:"dev.djconnect.ios",apns_environment:"sandbox",
  app_attest_environment:"development",app_attest_signing_shape:"development",
  distribution:"development",artifact_format:"djconnect-signed-app-tree-v1",roles:["moments"]},
 ios_widget_internal:{platform:"ipados",bundle_id:"dev.djconnect.ios",apns_environment:"sandbox",
  app_attest_environment:"development",app_attest_signing_shape:"development",
  distribution:"development",artifact_format:"djconnect-signed-app-tree-v1",roles:["widgetkit"],
  extension_bundle_id:"dev.djconnect.ios.track-insight-widget",extension_executable_sha256:"e".repeat(64)},
 ios_widget_testflight:{platform:"ipados",bundle_id:"dev.djconnect.ios",apns_environment:"production",
  app_attest_environment:"production",app_attest_signing_shape:"production",
  distribution:"testflight",artifact_format:"sha256-ipa-v1",roles:["widgetkit"],
  extension_bundle_id:"dev.djconnect.ios.track-insight-widget",extension_executable_sha256:"e".repeat(64)},
 watch_moments_internal:{platform:"watchos",bundle_id:"dev.djconnect.ios.watch",apns_environment:"sandbox",
  app_attest_environment:"development",app_attest_signing_shape:"development",distribution:"development",
  artifact_format:"djconnect-signed-app-tree-v1",roles:["watch_moments"],signed_capability:"watch_moment_app_attest_v1",
  signed_app_attest_environment_marker:"development"},
 watch_moments_testflight:{platform:"watchos",bundle_id:"dev.djconnect.ios.watch",apns_environment:"production",
  app_attest_environment:"production",app_attest_signing_shape:"production",
  distribution:"testflight",artifact_format:"sha256-ipa-v1",signed_capability:"watch_moment_app_attest_v1",signed_app_attest_environment_marker:"production",roles:["watch_moments"]},
 watch_widget_internal:{platform:"watchos",bundle_id:"dev.djconnect.ios.watch",apns_environment:"sandbox",
  app_attest_environment:"development",app_attest_signing_shape:"development",
  distribution:"development",artifact_format:"djconnect-signed-app-tree-v1",roles:["watch_smart_stack"],
  extension_bundle_id:"dev.djconnect.ios.watch.complications",extension_executable_sha256:"e".repeat(64)},
 watch_widget_testflight:{platform:"watchos",bundle_id:"dev.djconnect.ios.watch",apns_environment:"production",
  app_attest_environment:"production",app_attest_signing_shape:"production",
  distribution:"testflight",artifact_format:"sha256-ipa-v1",roles:["watch_smart_stack"],
  extension_bundle_id:"dev.djconnect.ios.watch.complications",extension_executable_sha256:"e".repeat(64)},
} as const;
function descriptor(profile:ProjectReleaseProfile,build:string) {
 return {schema_version:1,kind:"apple_project_push_release_v1",profile,build,team_id:"ZEML4LPXH4",source_sha:"a".repeat(40),
  signed_artifact_sha256:"b".repeat(64),signed_executable_sha256:"c".repeat(64),expires_at_ms:Date.now()+60_000,...roles[profile]};
}
const lookup=(d:ReturnType<typeof descriptor>)=>({profile:d.profile,platform:d.platform,bundleId:d.bundle_id,signedBuild:d.build,
 apnsEnvironment:d.apns_environment,appAttestEnvironment:d.app_attest_environment,role:d.roles[0]});
const algorithm={name:"ECDSA",hash:"SHA-256"} as const;
let pair: CryptoKeyPair;
function fixturePort(profile:ProjectReleaseProfile, alteration?: Partial<ProtectedProjectReleaseProvenance>,authority=labAuthority) {
 return createProtectedProjectReleaseIntake(env.DB,{...scope,profile},async(bytes,evidence)=>{
  if(!await crypto.subtle.verify(algorithm,pair.publicKey,evidence,bytes))return null;
  const raw=JSON.parse(new TextDecoder().decode(bytes))[1] as string;
  const d=JSON.parse(raw);
  return {...scope,kind:"verified_apple_project_release_provenance_v1",descriptorDigest:await sha256Hex(raw),
   sourceSha:d.source_sha,signedArtifactSha256:d.signed_artifact_sha256,signedExecutableSha256:d.signed_executable_sha256,
   extensionExecutableSha256:d.extension_executable_sha256??null,profile,workflowArtifactDigest:"f".repeat(64),
   runId:"321",runAttempt:"1",artifactId:"456",...alteration};
 },authority);
}
async function sign(raw:string,key=pair.privateKey) {
 return new Uint8Array(await crypto.subtle.sign(algorithm,key,projectReleaseProvenanceBytes(raw)));
}
describe("Unmounted generic Apple project-release receiver using real Worker D1",()=>{
 beforeAll(async()=>{
  for(const sql of [labSchema,legacySchema])for(const statement of sql.replace(/^--.*$/gm,"").split(";").map(x=>x.trim()).filter(Boolean))
   await env.DB.prepare(statement).run();
 });
 beforeEach(async()=>{
  await env.DB.prepare("DELETE FROM apple_project_push_releases").run();
  await env.DB.prepare("DELETE FROM ordinary_macos_alert_distributions").run();
  pair=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
 });
 it.each(Object.keys(roles) as ProjectReleaseProfile[])("admits a wholly new %s build as signed data with same exact scope",async profile=>{
  const intake=fixturePort(profile);
  for(const build of ["8721004","9652009"]) {
   const d=descriptor(profile,build);
   await expect(readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority)).rejects.toThrow();
   const raw=canonical(d);
   const result=await intake(raw,await sign(raw),signal());
   expect(await readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority)).toMatchObject(result);
  }
  expect(await env.DB.prepare("SELECT count(*) AS n FROM apple_project_push_releases").first()).toEqual({n:2});
 });
 const hash="a1".repeat(32);
 const macBuild=(build:string)=>({...descriptor("macos_widget_internal",build),mac_cdhash_sha256:hash});
 async function admitMac(d:ReturnType<typeof macBuild>|ReturnType<typeof descriptor>) {
  const raw=canonical(d);
  return fixturePort("macos_widget_internal")(raw,await sign(raw),signal());
 }
 const resolveMac=(value=hash,authority=labAuthority)=>readProjectMacWidgetReleaseByCDHash(env.DB,authority,value,signal());
 const resolveAlerts=()=>readProjectMacAlertReleaseByCDHash(env.DB,labAuthority,hash,signal());
 async function admitHost(widget:ReturnType<typeof macBuild>,patch:Record<string,unknown>={}) {
  const d={...descriptor("macos_internal",widget.build),roles:["ask_dj","moments"],expires_at_ms:widget.expires_at_ms,...patch};
  const raw=canonical(d);
  return fixturePort("macos_internal")(raw,await sign(raw),signal());
 }
 it.each(["source_sha","signed_artifact_sha256","signed_executable_sha256","expires_at_ms","roles"])
 ("rejects distinct Mac host and measurement descriptors (%s)",async field=>{
  const widget=macBuild("41200");
  await admitMac(widget);
  await expect(resolveAlerts()).rejects.toThrow();
  const value=field==="expires_at_ms"?widget.expires_at_ms+1:field==="roles"?["ask_dj"]:"f".repeat(field==="source_sha"?40:64);
  await admitHost(widget,{[field]:value});
  await expect(resolveAlerts()).rejects.toThrow();
 });
 it.each(["retired-host","retired-measurement","competing-measurement","competing-host","revoked"])
 ("binds Mac alert registration to the exact measured host through the final write (%s)",async mode=>{
  const widget=macBuild("41201");
  const host=await admitHost(widget);
  await expect(resolveAlerts()).rejects.toThrow();
  const measured=await admitMac(widget);
  const proof=await resolveAlerts();
  expect(proof).toMatchObject({descriptorDigest:host.descriptorDigest,measurementDigest:measured.descriptorDigest,
    signedBuild:widget.build,measurement:hash});
  const fence=projectMacAlertMeasurementFence(proof);
  const current=()=>env.DB.prepare("SELECT 1 AS accepted WHERE 1 "+fence.sql).bind(...fence.values).first();
  expect(await current()).toEqual({accepted:1});
  if(mode==="revoked")await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)").bind(labAuthority).run();
  else if(mode==="competing-measurement")await admitMac(macBuild("41202"));
  else if(mode==="competing-host")await admitHost(widget,{source_sha:"d".repeat(40)});
  else await env.DB.prepare("UPDATE apple_project_push_releases SET retired=1 WHERE descriptor_digest=?")
    .bind(mode==="retired-host"?host.descriptorDigest:measured.descriptorDigest).run();
  try {
   expect(await current()).toBeNull();
   await expect(resolveAlerts()).rejects.toThrow();
  } finally { await env.DB.prepare("DELETE FROM apple_project_push_release_revoked_authorities WHERE authority=?").bind(labAuthority).run(); }
 });
 it("limits the optional CDHash to canonical Mac widget evidence",()=>{
  for(const profile of Object.keys(roles) as ProjectReleaseProfile[]) {
   if(profile!=="macos_widget_internal")expect(()=>decodeProjectReleaseDescriptor(
    canonical({...descriptor(profile,"40100"),mac_cdhash_sha256:hash}),Date.now())).toThrow();
  }
  for(const value of [null,12,hash.toUpperCase(),hash.slice(1),hash+"0",hash+"\n"]) {
   expect(()=>decodeProjectReleaseDescriptor(canonical({...macBuild("40100"),mac_cdhash_sha256:value}),Date.now())).toThrow();
  }
 });
 it("requires a unique, live, verified Mac widget hash and build",async()=>{
  const legacy=descriptor("macos_widget_internal","40100");
  await admitMac(legacy);
  expect(await readProjectReleaseMembership(env.DB,lookup(legacy),signal(),labAuthority)).not.toHaveProperty("macCDHashSha256");
  await expect(resolveMac()).rejects.toThrow();
  const d=macBuild("40101"), receipt=await admitMac(d);
  expect(await readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority)).toMatchObject({macCDHashSha256:hash});
  expect(await resolveMac()).toEqual({...receipt,signedBuild:d.build,expiresAtMs:d.expires_at_ms});
  await expect(resolveMac(hash.toUpperCase())).rejects.toThrow();
  await expect(resolveMac(hash,"9".repeat(64))).rejects.toThrow();
  await expect(readProjectMacWidgetReleaseByCDHash(env.DB,labAuthority,hash,signal(),()=>d.expires_at_ms)).rejects.toThrow();
  const controller=new AbortController();
  controller.abort();
  await expect(readProjectMacWidgetReleaseByCDHash(env.DB,labAuthority,hash,controller.signal)).rejects.toThrow();
  await admitMac(macBuild("40102"));
  await expect(resolveMac()).rejects.toThrow();
  await env.DB.prepare("UPDATE apple_project_push_releases SET retired=1 WHERE build='40102'").run();
  expect((await resolveMac()).signedBuild).toBe(d.build);
  await admitMac({...descriptor("macos_widget_internal",d.build),source_sha:"d".repeat(40)});
  await expect(resolveMac()).rejects.toThrow();
 });
 it("rejects a changed descriptor or a revoked Mac catalog authority",async()=>{
  const d=macBuild("40104");
  await admitMac(d);
  await env.DB.prepare("UPDATE apple_project_push_releases SET descriptor=?").bind(canonical({...d,build:"40105"})).run();
  await expect(resolveMac()).rejects.toThrow();
  await env.DB.prepare("UPDATE apple_project_push_releases SET descriptor=?").bind(canonical(d)).run();
  expect((await resolveMac()).signedBuild).toBe(d.build);
  await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)").bind(labAuthority).run();
  try { await expect(resolveMac()).rejects.toThrow(); }
  finally { await env.DB.prepare("DELETE FROM apple_project_push_release_revoked_authorities WHERE authority=?").bind(labAuthority).run(); }
 });
 it("binds neutral mobile enrollment to an admitted application build in sandbox",async()=>{
  const authority = "e".repeat(64);
  const base={...descriptor("ios_internal","9876506"),roles:["ask_dj","moments"]};
  const intake=fixturePort(base.profile,undefined,authority);
  const raw=canonical(base);
  const result=await intake(raw,await sign(raw),signal());
  const selected=await selectProjectMobileDistribution(env.DB,authority,base.build,signal());
  expect(selected.signedEnvironmentReceiptSha256).toBe(result.descriptorDigest);
  expect(selected.projectExpiry).toBe(base.expires_at_ms);
  const catalog=projectMobileCatalogSQL(authority);
  expect(await env.DB.prepare(`SELECT d.build ${catalog} AND d.signed_receipt_sha256=?`)
   .bind("sandbox",result.descriptorDigest).first()).toEqual({build:base.build});
  expect(await env.DB.prepare(`SELECT d.build ${catalog} AND d.signed_receipt_sha256=?`)
   .bind("production",result.descriptorDigest).first()).toBeNull();
  await expect(selectProjectMobileDistribution(env.DB,authority,base.build,signal(),"f".repeat(64))).rejects.toThrow();
  await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities(authority) VALUES (?)")
   .bind(authority).run();
  await expect(selectProjectMobileDistribution(env.DB,authority,base.build,signal())).rejects.toThrow();
 });
 it("refuses a neutral match when iPhone and iPad rows disagree about the source",async()=>{
  const base={...descriptor("ios_internal","9876507"),roles:["ask_dj","moments"]};
  const intake=fixturePort(base.profile);
  for(const entry of [base,{...base,platform:"ios",source_sha:"d".repeat(40)}]) {
   const raw=canonical(entry);
   await intake(raw,await sign(raw),signal());
  }
  await expect(selectProjectMobileDistribution(env.DB,labAuthority,base.build,signal())).rejects.toThrow();
 });
 it("keeps the development Watch complication separate from TestFlight, mobile and Watch alerts",async()=>{
  const base=descriptor("watch_widget_internal","9876501"), intake=fixturePort(base.profile);
  for(const change of [{apns_environment:"production"},{app_attest_environment:"production"},
   {extension_bundle_id:"dev.djconnect.ios.track-insight-widget"},{roles:["watch_moments"]},{platform:"ios"}]){
   const wrong=canonical({...base,...change});
   await expect(intake(wrong,await sign(wrong),signal())).rejects.toThrow();
  }
  const raw=canonical(base);
  await intake(raw,await sign(raw),signal());
  const verify=(platform:string,realm:"sandbox"|"production")=>
   verifyProjectWidgetRole(env.DB,labAuthority,platform,base.build,signal(),realm);
  expect((await verify("watchos","sandbox")).role).toMatchObject({profile:"watch_widget_internal",
   role:"watch_smart_stack",targetPlatform:"watchos",appAttestEnvironment:"development"});
  await expect(verify("watchos","production")).rejects.toThrow();
  await expect(verify("ios","sandbox")).rejects.toThrow();
 });
 it("rejects foreign signer, producer provenance, realms, forbidden role, device names, and mismatched extension",async()=>{
  const base=descriptor("macos_internal","9652010"),raw=canonical(base),approved=await sign(raw),intake=fixturePort(base.profile);
  const attacker=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
  await expect(intake(raw,await sign(raw,attacker.privateKey),signal())).rejects.toThrow();
  for(const alteration of [{environment:"other"},{repositoryId:10002},{workflowPath:".github/workflows/feature.yml"},
   {workflowArtifactDigest:"not-a-digest"},{runAttempt:"0"},{artifactId:"unknown"},
   {sourceSha:"d".repeat(40)},{signedArtifactSha256:"d".repeat(64)},{signedExecutableSha256:"d".repeat(64)}]) {
   await expect(fixturePort(base.profile,alteration)(raw,approved,signal())).rejects.toThrow();
  }
  for(const difference of [{apns_environment:"production"},{app_attest_environment:"development"},
   {app_attest_signing_shape:"development"},{roles:["watch_smart_stack"]},{device:"macmini"}]) {
   const invalid=canonical({...base,...difference});
   await expect(intake(invalid,await sign(invalid),signal())).rejects.toThrow();
  }
  const watch=descriptor("watch_widget_testflight","9652010");
  const invalidWatch=canonical({...watch,extension_executable_sha256:watch.signed_executable_sha256});
  await expect(fixturePort(watch.profile)(invalidWatch,await sign(invalidWatch),signal())).rejects.toThrow();
  expect(await env.DB.prepare("SELECT count(*) AS n FROM apple_project_push_releases").first()).toEqual({n:0});
 });
 it("does not promote legacy release rows; retires and refuses replay or competing families",async()=>{
  const d=descriptor("macos_internal","9652011"),raw=canonical(d),intake=fixturePort(d.profile);
  const legacyRaw=canonical({schema_version:1,kind:"ordinary_mac_alert_signed_distribution_v1",build:d.build});
  await env.DB.prepare("INSERT INTO ordinary_macos_alert_distributions VALUES(?,?,?,?,?,?,0)")
   .bind(await sha256Hex(legacyRaw),"1","1",d.build,legacyRaw,"{}").run();
  await expect(readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority)).rejects.toThrow();
  const admitted=await intake(raw,await sign(raw),signal());
  const other=canonical({...d,source_sha:"d".repeat(40)});
  const competing=await intake(other,await sign(other),signal());
  await expect(readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority)).rejects.toThrow();
  await env.DB.prepare("UPDATE apple_project_push_releases SET retired=1 WHERE descriptor_digest=?")
   .bind(competing.descriptorDigest).run();
  expect(await readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority)).toMatchObject(admitted);
  await expect(readProjectReleaseMembership(env.DB,{...lookup(d),role:"ask_dj"},signal(),labAuthority)).rejects.toThrow();
  await expect(readProjectReleaseMembership(env.DB,{...lookup(d),apnsEnvironment:"production"},signal(),labAuthority)).rejects.toThrow();
  await expect(readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority,()=>d.expires_at_ms)).rejects.toThrow();
  await env.DB.prepare("UPDATE apple_project_push_releases SET retired=1 WHERE descriptor_digest=?")
   .bind(admitted.descriptorDigest).run();
  await expect(intake(raw,await sign(raw),signal())).rejects.toThrow();
  await expect(readProjectReleaseMembership(env.DB,lookup(d),signal(),labAuthority)).rejects.toThrow();
 });
 it("refuses past and new evidence for a revoked protected intake authority",async()=>{
 const authority="1".repeat(64),d=descriptor("ios_internal","79501001"),raw=canonical(d);
 const intake=fixturePort(d.profile,undefined,authority);
 await expect(intake(raw,await sign(raw),signal())).resolves.toBeDefined();
 await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities(authority) VALUES(?)").bind(authority).run();
 await expect(readProjectReleaseMembership(env.DB,lookup(d),signal(),authority)).rejects.toThrow();
 await expect(intake(raw,await sign(raw),signal())).rejects.toThrow();
 const fresh=canonical({...d,build:"79501002"});
 await expect(intake(fresh,await sign(fresh),signal())).rejects.toThrow();
});
});

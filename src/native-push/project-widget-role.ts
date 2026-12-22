import {widgetInstallationTarget} from "./installation-policy";
import {need} from "../surface-push/wire";
import {readProjectMacWidgetReleaseByCDHash,readProjectReleaseMembership} from "./project-release-catalog";

export const projectWidgetRoleVersion="djc-project-widget-role/1" as const;
/** Mac development signing and sandbox APS do not select the App Attest
 * realm. This exact, qualified family uses production Apple proof with
 * the independently signed development launch category. */
export const projectMacWidgetApplePolicy=Object.freeze({
 ...widgetInstallationTarget("macos","sandbox")!.apple,app_attest_environment:"production" as const,
});
export function projectWidgetRole(platform:unknown,realm?:"sandbox"|"production") {
 if(realm!==undefined&&realm!=="sandbox"&&realm!=="production")return null;
 if(platform==="macos"&&realm==="production")return null;
 if(platform==="watchos"&&realm==="sandbox")return Object.freeze({
  platform,profile:"watch_widget_internal",role:"watch_smart_stack",bundleId:"dev.djconnect.ios.watch",
  extensionBundle:"dev.djconnect.ios.watch.complications",kind:"DJConnectComplication",targetPlatform:"watchos",
  apnsEnvironment:"sandbox",appAttestEnvironment:"development"} as const);
 if((platform==="ios"||platform==="ipados")&&realm==="sandbox")return Object.freeze({
  platform,profile:"ios_widget_internal",role:"widgetkit",bundleId:"dev.djconnect.ios",
  extensionBundle:"dev.djconnect.ios.track-insight-widget",kind:"DJConnectSessionWidget",targetPlatform:"ios",
  apnsEnvironment:"sandbox",appAttestEnvironment:"development"} as const);
 if(platform==="macos")return Object.freeze({platform,profile:"macos_widget_internal" as const,role:"widgetkit",
  bundleId:"dev.djconnect.mac",extensionBundle:"dev.djconnect.mac.track-insight-widget",kind:"DJConnectSessionWidget",
  targetPlatform:"macos",apnsEnvironment:"sandbox",appAttestEnvironment:"production"} as const);
 const shared={apnsEnvironment:"production",appAttestEnvironment:"production"} as const;
 if(platform==="ios"||platform==="ipados")return Object.freeze({...shared,platform,
  profile:"ios_widget_testflight" as const,role:"widgetkit",bundleId:"dev.djconnect.ios",
  extensionBundle:"dev.djconnect.ios.track-insight-widget",kind:"DJConnectSessionWidget",targetPlatform:"ios"});
 if(platform==="watchos")return Object.freeze({...shared,platform,
  profile:"watch_widget_testflight" as const,role:"watch_smart_stack",bundleId:"dev.djconnect.ios.watch",
  extensionBundle:"dev.djconnect.ios.watch.complications",kind:"DJConnectComplication",targetPlatform:"watchos"});
 return null;
}

export async function verifyProjectWidgetRole(db:D1Database,authority:string,platform:unknown,signedBuild:unknown,
 signal:AbortSignal,realm?:"sandbox"|"production") {
 const role=projectWidgetRole(platform,realm);
 need(role&&typeof signedBuild==="string","native_project_widget_role_unavailable",403);
 const membership=await readProjectReleaseMembership(db,{...role,signedBuild},signal,authority);
 if(membership.macCDHashSha256!==undefined){
  const measured=await readProjectMacWidgetReleaseByCDHash(db,authority,membership.macCDHashSha256,signal);
  need(role.platform==="macos"&&measured.signedBuild===signedBuild&&measured.descriptorDigest===membership.descriptorDigest,
   "native_project_widget_role_unavailable",403);
 }
 return Object.freeze({authority,role,signedBuild,...membership});
}

/** Same current release facts rechecked in guarded writes; no time-of-check grant. */
export function projectWidgetReleaseFence(proof:Awaited<ReturnType<typeof verifyProjectWidgetRole>>,grantExpiry:number) {
 const clock="CAST(unixepoch('subsec')*1000 AS INTEGER)";
 const role=proof.role;
 const hash=proof.macCDHashSha256;
 const measurement=hash===undefined?"":`AND json_extract(q.descriptor,'$.mac_cdhash_sha256')=?
   AND NOT EXISTS (SELECT 1 FROM apple_project_push_releases h WHERE h.authority=q.authority AND h.profile=q.profile
    AND h.platform=q.platform AND h.bundle=q.bundle AND h.retired=0 AND h.expires_at>${clock}
    AND h.family<>q.family AND json_extract(h.descriptor,'$.mac_cdhash_sha256')=json_extract(q.descriptor,'$.mac_cdhash_sha256'))`;
 return {
  sql:`EXISTS(SELECT 1 FROM apple_project_push_releases q WHERE q.authority=? AND q.descriptor_digest=?
   AND q.profile=? AND q.platform=? AND q.bundle=? AND q.build=? AND q.retired=0 AND q.expires_at>${clock} AND q.expires_at>=?
   AND json_extract(q.descriptor,'$.apns_environment')=?
   AND json_extract(q.descriptor,'$.app_attest_environment')=?
   AND json_extract(q.descriptor,'$.extension_bundle_id')=? AND json_extract(q.descriptor,'$.roles')=?
   ${measurement}
   AND NOT EXISTS (SELECT 1 FROM apple_project_push_release_revoked_authorities r WHERE r.authority=q.authority)
   AND NOT EXISTS (SELECT 1 FROM apple_project_push_releases o WHERE o.authority=q.authority AND o.profile=q.profile
    AND o.bundle=q.bundle AND o.build=q.build AND o.retired=0 AND o.expires_at>${clock}
    AND ((o.platform=q.platform AND o.family<>q.family)
     OR (q.profile IN ('ios_widget_testflight','ios_widget_internal') AND o.platform IN ('ios','ipados') AND
      (o.source<>q.source OR o.artifact<>q.artifact OR o.executable<>q.executable
       OR json_extract(o.descriptor,'$.extension_executable_sha256') IS NOT json_extract(q.descriptor,'$.extension_executable_sha256'))))))`,
  values:[proof.authority,proof.descriptorDigest,role.profile,role.platform,role.bundleId,proof.signedBuild,
   grantExpiry,role.apnsEnvironment,role.appAttestEnvironment,role.extensionBundle,JSON.stringify([role.role]),...(hash===undefined?[]:[hash])] as const,
 };
}

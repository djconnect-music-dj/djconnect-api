/** Unmounted project release provenance. This module is not a public route,
 * an Apple verifier, a device receipt, or a consent/dispatch authority. */
import {sha256Hex} from "../crypto";
import {closed} from "../surface-push/issuer-wire";
import {canonical, need, parseStrictJson} from "../surface-push/wire";

const domain = "DJC-APPLE-PROJECT-PUSH-RELEASE-V1";
const unavailable = "project_release_evidence_unavailable";
const fields = ["schema_version","kind","profile","platform","bundle_id","team_id","build","source_sha",
 "signed_artifact_sha256","signed_executable_sha256","artifact_format","distribution","apns_environment",
 "app_attest_environment","app_attest_signing_shape","roles","expires_at_ms"] as const;
const decimal = /^[1-9][0-9]{0,19}$/;
const hex = /^[a-f0-9]{64}$/;
const git = /^[a-f0-9]{40}$/;
export const PROJECT_ACTIVITY_PLAYBACK_SCOPE = "private_existing_activity_playback_v1";
const playbackScopeField = "activitykit_playback_update_scope";
const team = "ZEML4LPXH4";
const policies = {
 macos_internal: {platforms:["macos"],bundle:"dev.djconnect.mac",apns:"sandbox",attest:"production",
  distribution:"development",format:"djconnect-signed-app-tree-v1",shape:"mac_cdhash_no_environment",extension:null,roles:["ask_dj","moments"]},
 ios_testflight: {platforms:["ios","ipados"],bundle:"dev.djconnect.ios",apns:"production",attest:"production",
  distribution:"testflight",format:"sha256-ipa-v1",shape:"production",extension:null,roles:["ask_dj","live_activity","moments"]},
 ios_internal: {platforms:["ios","ipados"],bundle:"dev.djconnect.ios",apns:"sandbox",attest:"development",
  distribution:"development",format:"djconnect-signed-app-tree-v1",shape:"development",extension:null,roles:["ask_dj","live_activity","moments"]},
 macos_widget_internal: {platforms:["macos"],bundle:"dev.djconnect.mac",apns:"sandbox",attest:"production",
  distribution:"development",format:"djconnect-signed-app-tree-v1",shape:"mac_cdhash_no_environment",
  extension:"dev.djconnect.mac.track-insight-widget",roles:["widgetkit"]},
 ios_widget_internal: {platforms:["ios","ipados"],bundle:"dev.djconnect.ios",apns:"sandbox",attest:"development",
  distribution:"development",format:"djconnect-signed-app-tree-v1",shape:"development",extension:"dev.djconnect.ios.track-insight-widget",roles:["widgetkit"]},
 ios_widget_testflight: {platforms:["ios","ipados"],bundle:"dev.djconnect.ios",apns:"production",attest:"production",
  distribution:"testflight",format:"sha256-ipa-v1",shape:"production",extension:"dev.djconnect.ios.track-insight-widget",roles:["widgetkit"]},
 watch_moments_internal: {platforms:["watchos"],bundle:"dev.djconnect.ios.watch",apns:"sandbox",attest:"development",
  distribution:"development",format:"djconnect-signed-app-tree-v1",shape:"development",extension:null,roles:["watch_moments"]},
 watch_moments_testflight: {platforms:["watchos"],bundle:"dev.djconnect.ios.watch",apns:"production",attest:"production",
  distribution:"testflight",format:"sha256-ipa-v1",shape:"production",extension:null,roles:["watch_moments"]},
 watch_widget_internal: {platforms:["watchos"],bundle:"dev.djconnect.ios.watch",apns:"sandbox",attest:"development",
  distribution:"development",format:"djconnect-signed-app-tree-v1",shape:"development",extension:"dev.djconnect.ios.watch.complications",roles:["watch_smart_stack"]},
 watch_widget_testflight: {platforms:["watchos"],bundle:"dev.djconnect.ios.watch",apns:"production",attest:"production",
  distribution:"testflight",format:"sha256-ipa-v1",shape:"production",extension:"dev.djconnect.ios.watch.complications",roles:["watch_smart_stack"]},
} as const;
export type ProjectReleaseProfile = keyof typeof policies;
export interface ProtectedProjectReleaseProvenance {
 readonly kind: "verified_apple_project_release_provenance_v1";
 readonly descriptorDigest: string;
 readonly sourceSha: string;
 readonly signedArtifactSha256: string;
 readonly signedExecutableSha256: string;
 readonly extensionExecutableSha256: string | null;
 readonly repositoryId: number;
 readonly workflowPath: string;
 readonly environment: string;
 readonly profile: ProjectReleaseProfile;
 readonly workflowArtifactDigest: string;
 readonly runId: string;
 readonly runAttempt: string;
 readonly artifactId: string;
}
interface Descriptor {
 readonly profile: ProjectReleaseProfile;
 readonly platform: string;
 readonly bundle_id: string;
 readonly build: string;
 readonly source_sha: string;
 readonly signed_artifact_sha256: string;
 readonly signed_executable_sha256: string;
 readonly extension_executable_sha256: string | null;
 readonly mac_cdhash_sha256?: string;
 readonly apns_environment: string;
 readonly app_attest_environment: string;
 readonly roles: readonly string[];
 readonly activitykit_playback_update_scope: typeof PROJECT_ACTIVITY_PLAYBACK_SCOPE | null;
 readonly expires_at_ms: number;
}
function decode(raw: string, now: number): Descriptor {
 need(raw.length>0&&raw.length<=4096,unavailable,403);
 const d=parseStrictJson(raw);
 need(d!==null&&typeof d==="object"&&!Array.isArray(d),unavailable,403);
 const profile=Object.getOwnPropertyDescriptor(d,"profile")?.value;

 need(typeof profile==="string"&&Object.hasOwn(policies,profile),unavailable,403);
 const p=policies[profile as ProjectReleaseProfile];
 const nativeWatch=profile==="watch_moments_testflight"||profile==="watch_moments_internal";
 const hasPlayback=Object.hasOwn(d,playbackScopeField);
 need(!hasPlayback || (profile==="ios_internal"||profile==="ios_testflight"),unavailable,403);
 const hasMacHash=Object.hasOwn(d,"mac_cdhash_sha256");
 need(!hasMacHash || profile==="macos_widget_internal",unavailable,403);
 const extensionFields=hasMacHash ? ["extension_bundle_id","extension_executable_sha256","mac_cdhash_sha256"]
  : ["extension_bundle_id","extension_executable_sha256"];
 closed(d,hasPlayback ? [...fields,playbackScopeField] : p.extension ? [...fields,...extensionFields] : nativeWatch
  ? [...fields,"signed_capability","signed_app_attest_environment_marker"] : fields);
 need(!nativeWatch || d.signed_capability==="watch_moment_app_attest_v1" &&
  d.signed_app_attest_environment_marker===p.attest,unavailable,403);
 need(canonical(d)===raw && d.schema_version===1 && d.kind==="apple_project_push_release_v1"
  && d.app_attest_signing_shape===p.shape,unavailable,403);
 const macHash=d.mac_cdhash_sha256;
 need(!hasMacHash || typeof macHash==="string"&&hex.test(macHash),unavailable,403);
 const extension=d.extension_executable_sha256;
 need(p.extension===null || d.extension_bundle_id===p.extension && typeof extension==="string"
  && hex.test(extension) && extension!==d.signed_executable_sha256,unavailable,403);
 need(typeof d.platform==="string" && p.platforms.some(value=>value===d.platform) && d.bundle_id===p.bundle && d.team_id===team
  && d.apns_environment===p.apns && d.app_attest_environment===p.attest && d.distribution===p.distribution
  && d.artifact_format===p.format,unavailable,403);
 need(typeof d.build==="string" && decimal.test(d.build) && typeof d.source_sha==="string" && git.test(d.source_sha)
  && typeof d.signed_artifact_sha256==="string" && hex.test(d.signed_artifact_sha256)
  && typeof d.signed_executable_sha256==="string" && hex.test(d.signed_executable_sha256),unavailable,403);
 const roles=d.roles;
 const expires=d.expires_at_ms;
 need(!hasPlayback || (d[playbackScopeField]===PROJECT_ACTIVITY_PLAYBACK_SCOPE && canonical(roles)==='["ask_dj","live_activity","moments"]'),unavailable,403);
 need(Array.isArray(roles)&&roles.length>0&&roles.length<=p.roles.length &&
  roles.every((v,i)=>typeof v==="string"&&p.roles.some(role=>role===v)&&(i===0||roles[i-1]<v))
  && typeof expires==="number"&&Number.isSafeInteger(expires)&&now<expires,unavailable,403);
 return Object.freeze({profile:profile as ProjectReleaseProfile,platform:d.platform,bundle_id:p.bundle,build:d.build,
  ...(hasMacHash&&typeof macHash==="string"?{mac_cdhash_sha256:macHash}:{}),
  source_sha:d.source_sha,signed_artifact_sha256:d.signed_artifact_sha256,signed_executable_sha256:d.signed_executable_sha256,extension_executable_sha256:typeof extension==="string"?extension:null,
  apns_environment:p.apns,app_attest_environment:p.attest,roles:Object.freeze([...roles]),activitykit_playback_update_scope:hasPlayback?PROJECT_ACTIVITY_PLAYBACK_SCOPE:null,expires_at_ms:expires});
}
export {decode as decodeProjectReleaseDescriptor};

export function projectReleaseProvenanceBytes(rawDescriptor: string): Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([domain,rawDescriptor])));
}
export interface ProjectReleaseProducerPin {
 readonly repositoryId: number;
 readonly workflowPath: string;
 readonly environment: string;
 readonly profile: ProjectReleaseProfile;
}
/** Only immutable server composition can supply this port/pin. The future port
 * must verify protected workflow provenance, exact signed package and artifact
 * role facts independently. No production verifier is bound at present. */
export function createProtectedProjectReleaseIntake(db: D1Database, pin: ProjectReleaseProducerPin,
 verifyProtected: (bytes: Uint8Array<ArrayBuffer>, evidence: Uint8Array<ArrayBuffer>, signal: AbortSignal)
  => Promise<ProtectedProjectReleaseProvenance | null>, authority: string, now=Date.now) {
 const selected=Object.freeze({...pin});
 return async (raw: string, evidence: Uint8Array<ArrayBuffer>, signal: AbortSignal) => {
  const d=decode(raw,now());
  need(hex.test(authority) && d.profile===selected.profile && evidence.byteLength>0&&evidence.byteLength<=16_384&&!signal.aborted,unavailable,403);
  const digest=await sha256Hex(raw);
  const approved=await verifyProtected(projectReleaseProvenanceBytes(raw),Uint8Array.from(evidence),signal);
  need(approved?.kind==="verified_apple_project_release_provenance_v1" && approved.descriptorDigest===digest
    && approved.sourceSha===d.source_sha && approved.signedArtifactSha256===d.signed_artifact_sha256
    && approved.signedExecutableSha256===d.signed_executable_sha256 && approved.extensionExecutableSha256===d.extension_executable_sha256
    && approved.profile===d.profile
    && approved.repositoryId===selected.repositoryId && approved.workflowPath===selected.workflowPath
    && approved.environment===selected.environment && hex.test(approved.workflowArtifactDigest)
    && decimal.test(approved.runId) && decimal.test(approved.runAttempt) && decimal.test(approved.artifactId)
    && !signal.aborted && now()<d.expires_at_ms,unavailable,403);
  const family=await sha256Hex(canonical([d.profile,d.platform,d.bundle_id,d.build,d.source_sha,d.signed_artifact_sha256,d.signed_executable_sha256,d.extension_executable_sha256]));
  const provenance=await sha256Hex(canonical([approved.repositoryId,approved.workflowPath,approved.environment,
   approved.runId,approved.runAttempt,approved.artifactId,approved.workflowArtifactDigest,approved.descriptorDigest]));
  need(!signal.aborted && now()<d.expires_at_ms,unavailable,403);
  // Same immutable family cannot change scope or resurrect a retired row.
  const row=await db.prepare(`INSERT INTO apple_project_push_releases
    (authority,family,descriptor_digest,profile,platform,bundle,build,source,artifact,executable,expires_at,descriptor,provenance_digest)
    SELECT ?,?,?,?,?,?,?,?,?,?,?,?,? WHERE ?>CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)
    AND NOT EXISTS (SELECT 1 FROM apple_project_push_release_revoked_authorities WHERE authority=?)
    ON CONFLICT(authority,family) DO UPDATE SET family=excluded.family
    WHERE descriptor_digest=excluded.descriptor_digest AND descriptor=excluded.descriptor AND retired=0
    RETURNING descriptor_digest`)
   .bind(authority,family,digest,d.profile,d.platform,d.bundle_id,d.build,d.source_sha,d.signed_artifact_sha256,
    d.signed_executable_sha256,d.expires_at_ms,raw,provenance,d.expires_at_ms,authority).first<{descriptor_digest:string}>();
  need(row?.descriptor_digest===digest&&!signal.aborted&&now()<d.expires_at_ms,unavailable,403);
  return Object.freeze({descriptorDigest:digest});
 };
}
export interface VerifiedProjectReleaseLookup {
 readonly profile: ProjectReleaseProfile;
 readonly platform: string;
 readonly bundleId: string;
 readonly signedBuild: string;
 readonly role: string;
 readonly apnsEnvironment: string;
 readonly appAttestEnvironment: string;
}
/** Server-side only: callers must independently verify Apple proof and all live
 * pair, scope/consent, and replay checks. This lookup grants none of them. */
async function readVerifiedProjectRelease(db: D1Database, lookup: VerifiedProjectReleaseLookup,
 signal: AbortSignal, authority: string, now=Date.now) {
 const l=Object.freeze({...lookup});
 need(hex.test(authority)&&Object.hasOwn(policies,l.profile)&&decimal.test(l.signedBuild)&&!signal.aborted,unavailable,403);
 const policy=policies[l.profile];
 need(policy.platforms.some(x=>x===l.platform)&&policy.bundle===l.bundleId&&policy.apns===l.apnsEnvironment
  &&policy.attest===l.appAttestEnvironment&&policy.roles.some(x=>x===l.role),unavailable,403);
 const rows=await db.prepare(`SELECT descriptor_digest,descriptor FROM apple_project_push_releases
  WHERE authority=? AND profile=? AND platform=? AND bundle=? AND build=? AND retired=0 AND expires_at>?
  AND NOT EXISTS (SELECT 1 FROM apple_project_push_release_revoked_authorities WHERE authority=?)
  ORDER BY family LIMIT 2`).bind(authority,l.profile,l.platform,l.bundleId,l.signedBuild,now(),authority)
  .all<{descriptor_digest:string;descriptor:string}>();
 // No ordering, fallback, old table, or request-provided evidence can break a tie.
 need(rows.results.length===1&&!signal.aborted,unavailable,403);
 const row=rows.results[0];
 need(hex.test(row.descriptor_digest)&&await sha256Hex(row.descriptor)===row.descriptor_digest,unavailable,403);
 const d=decode(row.descriptor,now());
 need(!signal.aborted&&d.profile===l.profile&&d.platform===l.platform&&d.bundle_id===l.bundleId&&d.build===l.signedBuild
  &&d.apns_environment===l.apnsEnvironment&&d.app_attest_environment===l.appAttestEnvironment
  &&d.roles.includes(l.role),unavailable,403);
 return Object.freeze({descriptorDigest:row.descriptor_digest,descriptor:d,canonicalDescriptor:row.descriptor});
}

export async function readProjectReleaseMembership(db:D1Database, lookup:VerifiedProjectReleaseLookup, signal:AbortSignal,
 authority:string, now=Date.now) {
 const row=await readVerifiedProjectRelease(db,lookup,signal,authority,now);
 return Object.freeze({descriptorDigest:row.descriptorDigest,expiresAtMs:row.descriptor.expires_at_ms,
  ...(row.descriptor.mac_cdhash_sha256?{macCDHashSha256:row.descriptor.mac_cdhash_sha256}:{})});
}

export async function readProjectMobileActivityDistribution(db:D1Database, platform:"ios"|"ipados", build:string,
 authority:string, deadline:number, signal:AbortSignal, now=Date.now) {
 const row=await readVerifiedProjectRelease(db,{platform,signedBuild:build,profile:"ios_internal",role:"live_activity",
  bundleId:"dev.djconnect.ios",apnsEnvironment:"sandbox",appAttestEnvironment:"development"},signal,authority,now);
 const d=row.descriptor;
 need(d.activitykit_playback_update_scope===PROJECT_ACTIVITY_PLAYBACK_SCOPE&&now()<deadline&&deadline<=d.expires_at_ms,
  unavailable,403);
 return Object.freeze({team,environment:"sandbox" as const, signedArtifactSha256:d.signed_artifact_sha256,
  signedEnvironmentReceiptSha256:row.descriptorDigest,canonicalReceiptJSON:row.canonicalDescriptor,
  activitykitUpdateScope:null,activitykitPlaybackUpdateScope:PROJECT_ACTIVITY_PLAYBACK_SCOPE,project:true as const});
}

export async function readProjectPrivateActivityPlayback(db:D1Database, scope:Pick<VerifiedProjectReleaseLookup,"platform"|"signedBuild"|"apnsEnvironment">,
 authority:string, expected:Readonly<{source:string;artifact:string;executable:string;deadline:number}>, signal:AbortSignal, now=Date.now) {
 const sandbox=scope.apnsEnvironment==="sandbox";
 const row=await readVerifiedProjectRelease(db,{...scope,profile:sandbox?"ios_internal":"ios_testflight",
  role:"live_activity",bundleId:"dev.djconnect.ios",appAttestEnvironment:sandbox?"development":"production"},signal,authority,now);
 const d=row.descriptor;
 need(d.activitykit_playback_update_scope===PROJECT_ACTIVITY_PLAYBACK_SCOPE&&d.source_sha===expected.source&&
  d.signed_artifact_sha256===expected.artifact&&d.signed_executable_sha256===expected.executable&&
  now()<expected.deadline&&expected.deadline<=d.expires_at_ms,unavailable,403);
 return row.descriptorDigest;
}

/** Digest is the retained protected owner receipt, not a build selector supplied
 * by a request. Reuse the canonical parser and unique-current membership rule. */
export async function readNativeWatchMomentProjectRelease(db:D1Database, authority:string,
 descriptorDigest:string, signal:AbortSignal,now=Date.now,
 profile:"watch_moments_testflight"|"watch_moments_internal"="watch_moments_testflight") {
 need(profile==="watch_moments_testflight"||profile==="watch_moments_internal",unavailable,403);
 const platform="watchos",policy=policies[profile],bundleId=policy.bundle;
 need(hex.test(authority)&&hex.test(descriptorDigest)&&!signal.aborted,unavailable,403);
 const exact=await db.prepare(`SELECT build FROM apple_project_push_releases
  WHERE authority=? AND descriptor_digest=? AND profile=? AND platform=? AND bundle=? AND retired=0 AND expires_at>?
  AND NOT EXISTS (SELECT 1 FROM apple_project_push_release_revoked_authorities WHERE authority=?)
  LIMIT 2`).bind(authority,descriptorDigest,profile,platform,bundleId,now(),authority).all<{build:string}>();
 need(exact.results.length===1&&!signal.aborted,unavailable,403);
 const signedBuild=exact.results[0].build;
 const membership=await readProjectReleaseMembership(db,{profile,platform,bundleId,signedBuild,
  apnsEnvironment:policy.apns,appAttestEnvironment:policy.attest,role:"watch_moments"},signal,authority,now);
 need(membership.descriptorDigest===descriptorDigest,unavailable,403);
 return Object.freeze({...membership,signedBuild,distribution:policy.distribution,apns:policy.apns});
}

/** Resolve only the independently verified Mac App Attest CDHash. Both hash
 * and build must be unique in the same live catalog snapshot. Legacy rows
 * remain available for build membership, never for this proof. */
export async function readProjectMacWidgetReleaseByCDHash(db:D1Database, authority:string,
 macCDHashSha256:string, signal:AbortSignal, now=Date.now) {
 const profile="macos_widget_internal", policy=policies[profile];
 need(typeof authority==="string"&&hex.test(authority)&&typeof macCDHashSha256==="string"
  &&hex.test(macCDHashSha256)&&!signal.aborted,unavailable,403);
 const rows=await db.prepare(`WITH live AS (
  SELECT * FROM apple_project_push_releases
  WHERE authority=? AND profile=? AND platform='macos' AND bundle=? AND retired=0 AND expires_at>?
  AND NOT EXISTS (SELECT 1 FROM apple_project_push_release_revoked_authorities WHERE authority=?)
 ) SELECT q.build,q.descriptor_digest,q.descriptor,q.expires_at,q.source,q.artifact,q.executable,
  (SELECT count(*) FROM live o WHERE o.build=q.build) AS build_count
  FROM live q WHERE json_extract(q.descriptor,'$.mac_cdhash_sha256')=? LIMIT 2`)
  .bind(authority,profile,policy.bundle,now(),authority,macCDHashSha256)
  .all<{build:string;descriptor_digest:string;descriptor:string;expires_at:number;source:string;
        artifact:string;executable:string;build_count:number}>();
 need(rows.success&&rows.results.length===1&&!signal.aborted,unavailable,403);
 const row=rows.results[0];
 need(row.build_count===1&&hex.test(row.descriptor_digest)
  &&await sha256Hex(row.descriptor)===row.descriptor_digest,unavailable,403);
 const d=decode(row.descriptor,now());
 need(!signal.aborted&&d.profile===profile&&d.mac_cdhash_sha256===macCDHashSha256
  &&d.build===row.build&&d.expires_at_ms===row.expires_at&&d.source_sha===row.source
  &&d.signed_artifact_sha256===row.artifact&&d.signed_executable_sha256===row.executable,unavailable,403);
 return Object.freeze({signedBuild:d.build,descriptorDigest:row.descriptor_digest,expiresAtMs:d.expires_at_ms});
}


/** The protected pair of Mac descriptors records the host CodeDirectory
 * measurement on the extension projection. It identifies the same signed
 * parent binary only. Its role and all device permissions stay independent. */
export async function readProjectMacAlertReleaseByCDHash(db:D1Database, authority:string,
 measurement:string, signal:AbortSignal, now=Date.now) {
 const measured=await readProjectMacWidgetReleaseByCDHash(db,authority,measurement,signal,now);
 const scope={platform:"macos",bundleId:"dev.djconnect.mac",signedBuild:measured.signedBuild,
  apnsEnvironment:"sandbox",appAttestEnvironment:"production"} as const;
 const [host,extension]=await Promise.all([
  readVerifiedProjectRelease(db,{...scope,profile:"macos_internal",role:"ask_dj"},signal,authority,now),
  readVerifiedProjectRelease(db,{...scope,profile:"macos_widget_internal",role:"widgetkit"},signal,authority,now),
 ]);
 const h=host.descriptor,w=extension.descriptor;
 need(!signal.aborted&&measured.descriptorDigest===extension.descriptorDigest&&w.mac_cdhash_sha256===measurement
  &&canonical(h.roles)==='["ask_dj","moments"]'&&h.source_sha===w.source_sha
  &&h.signed_artifact_sha256===w.signed_artifact_sha256&&h.signed_executable_sha256===w.signed_executable_sha256
  &&h.expires_at_ms===w.expires_at_ms&&now()<h.expires_at_ms,unavailable,403);
 return Object.freeze({authority,measurement,signedBuild:h.build,descriptorDigest:host.descriptorDigest,
  hostDescriptor:host.canonicalDescriptor,measurementDigest:measured.descriptorDigest,
  measurementDescriptor:extension.canonicalDescriptor});
}

/** Recheck both immutable projections and the unique Apple measurement in
 * the same D1 write that registers this paired key. The retained release
 * digest continues to be the independent macos_internal alert grant. */
export function projectMacAlertMeasurementFence(proof:Awaited<ReturnType<typeof readProjectMacAlertReleaseByCDHash>>) {
 const nowSQL="CAST(unixepoch('subsec')*1000 AS INTEGER)";
 return {sql:`AND EXISTS(SELECT 1 FROM apple_project_push_releases h
  JOIN apple_project_push_releases w ON w.authority=h.authority AND w.platform=h.platform AND w.bundle=h.bundle
   AND w.build=h.build AND w.source=h.source AND w.artifact=h.artifact AND w.executable=h.executable AND w.expires_at=h.expires_at
  WHERE h.authority=? AND h.profile='macos_internal' AND w.profile='macos_widget_internal'
   AND h.platform='macos' AND h.bundle='dev.djconnect.mac' AND h.build=? AND h.retired=0 AND w.retired=0 AND h.expires_at>${nowSQL}
   AND h.descriptor_digest=? AND h.descriptor=? AND w.descriptor_digest=? AND w.descriptor=?
   AND h.source=json_extract(h.descriptor,'$.source_sha') AND h.artifact=json_extract(h.descriptor,'$.signed_artifact_sha256')
   AND h.executable=json_extract(h.descriptor,'$.signed_executable_sha256')
   AND h.expires_at=json_extract(h.descriptor,'$.expires_at_ms')
   AND NOT EXISTS(SELECT 1 FROM apple_project_push_release_revoked_authorities r WHERE r.authority=h.authority)
   AND NOT EXISTS(SELECT 1 FROM apple_project_push_releases o WHERE o.authority=h.authority
    AND o.platform=h.platform AND o.bundle=h.bundle AND o.retired=0 AND o.expires_at>${nowSQL}
    AND ((o.profile=h.profile AND o.family<>h.family AND o.build=h.build)
      OR (o.profile=w.profile AND o.family<>w.family AND (o.build=w.build OR json_extract(o.descriptor,'$.mac_cdhash_sha256')=?)))))`,
  values:[proof.authority,proof.signedBuild,proof.descriptorDigest,proof.hostDescriptor,proof.measurementDigest,
   proof.measurementDescriptor,proof.measurement]};
}

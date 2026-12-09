/** Generic Mac alert release membership. This is not recipient or send authority. */
import {need} from "../surface-push/wire";
import {readProjectReleaseMembership} from "./project-release-catalog";

/** Deliberately distinct from the retired device-specific #357 wire value. */
export const projectMacAttestationProfile="macos_project_release_v1" as const;
export interface ProjectReleaseRuntimeConfig {
 readonly PROJECT_RELEASE_CATALOG_AUTHORITY?:string;
}
const digest=/^[0-9a-f]{64}$/;
const bundle="dev.djconnect.mac";
const nowSQL="CAST(unixepoch('subsec')*1000 AS INTEGER)";
const unavailable="ordinary_macos_development_distribution_unavailable";
/** This is a protected project-wide authority pin, never request/device data.
 * It is absent in all deployment profiles. Installing a pin alone cannot admit
 * a build: a separately approved writer must admit authenticated release rows. */
export function projectReleaseAuthority(config:ProjectReleaseRuntimeConfig):string|undefined {
 const authority=config.PROJECT_RELEASE_CATALOG_AUTHORITY;
 return typeof authority==="string"&&digest.test(authority)?authority:undefined;
}

function scoped(authority:string) {
 // Only a checked SHA-256 pin can reach the SQL literal composition below.
 need(digest.test(authority),unavailable,503);
 return `FROM apple_project_push_releases q
 WHERE q.authority='${authority}' AND q.profile='macos_internal' AND q.platform='macos' AND q.bundle='${bundle}'
 AND q.retired=0 AND q.expires_at>${nowSQL}
 AND NOT EXISTS(SELECT 1 FROM apple_project_push_release_revoked_authorities r WHERE r.authority=q.authority)
 AND NOT EXISTS(SELECT 1 FROM apple_project_push_releases o WHERE o.authority=q.authority AND o.profile=q.profile
  AND o.platform=q.platform AND o.bundle=q.bundle AND o.build=q.build AND o.retired=0 AND o.expires_at>${nowSQL}
  AND o.family<>q.family)
 AND json_extract(q.descriptor,'$.apns_environment')='sandbox'
 AND json_extract(q.descriptor,'$.app_attest_environment')='production'
 AND json_extract(q.descriptor,'$.roles')='["ask_dj","moments"]'`;
}

/** Recheck the same catalog family inside the existing atomic registration,
 * renewal, consent and final delivery SQL. Legacy remains a separate branch. */
export function projectMacCatalogSQL(authority:string) {
 return `FROM (SELECT q.descriptor_digest AS signed_receipt_sha256,q.build
     ${scoped(authority)}) d WHERE ?='sandbox'`;
}

export function projectMacPairedSQL(authority:string) {
 return `(json_extract(p.original_json,'$.client_type')='macos'
 AND json_extract(p.original_json,'$.apns_environment')='sandbox'
 AND json_extract(p.original_json,'$.attestation_profile')='${projectMacAttestationProfile}'
 AND EXISTS(SELECT 1 ${scoped(authority)} AND q.descriptor_digest=p.distribution_receipt_sha256))`;
}

export async function selectProjectMacDistribution(db:D1Database, authority:string, signedBuild:string,
 signal:AbortSignal) {
 const scope={profile:"macos_internal",platform:"macos",bundleId:bundle,signedBuild,
  apnsEnvironment:"sandbox",appAttestEnvironment:"production"} as const;
 const membership=await readProjectReleaseMembership(db,{...scope,role:"ask_dj"},signal,authority);
 const moment=await readProjectReleaseMembership(db,{...scope,role:"moments"},signal,authority);
 need(!signal.aborted&&membership.descriptorDigest===moment.descriptorDigest&&membership.expiresAtMs===moment.expiresAtMs,
  unavailable,503);
 return {signedEnvironmentReceiptSha256:membership.descriptorDigest,projectExpiry:membership.expiresAtMs};
}

/** Do not promise a renewed certificate lease beyond the original release. */
export function projectMacRenewalExpirySQL(authority:string|undefined) {
 return authority ? `CASE WHEN json_extract(p.original_json,'$.attestation_profile')='${projectMacAttestationProfile}'
 THEN (SELECT q.expires_at ${scoped(authority)} AND q.descriptor_digest=p.distribution_receipt_sha256 LIMIT 1)
 ELSE p.evidence_expires_at_ms END` : "p.evidence_expires_at_ms";
}

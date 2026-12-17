import {projectMobilePairedSQL} from "../native-push/project-release-runtime";
import { sha256Hex } from "../crypto";
import { canonical, need, parseStrictJson } from "../surface-push/wire";
import { openRealmProvider } from "../surface-push/realm-provider";
import { type ProviderConfiguration } from "../surface-push/provider";
import type { ApnsEnvironment } from "../types";

const unavailable = "host_wake_ordinary_distribution_unavailable";
const team = "ZEML4LPXH4";
const bundle = "dev.djconnect.ios";
export const ACTIVITY_UPDATE_SCOPE = "neutral_existing_activity_v1";
export const ACTIVITY_PLAYBACK_SCOPE = "private_existing_activity_playback_v1";
export type ActivityUpdateScope = typeof ACTIVITY_UPDATE_SCOPE | typeof ACTIVITY_PLAYBACK_SCOPE;
export const isActivityUpdateScope = (value:unknown):value is ActivityUpdateScope =>
  value === ACTIVITY_UPDATE_SCOPE || value === ACTIVITY_PLAYBACK_SCOPE;

/** Use with the original retained pair as p, including in the last write/read fence. */
export const ordinaryPairedMobileDistributionSQL = `EXISTS(SELECT 1 FROM ordinary_host_wake_distributions d
 WHERE d.signed_receipt_sha256=p.distribution_receipt_sha256 AND d.retired=0 AND d.bundle_id='dev.djconnect.ios'
 AND d.team_id='ZEML4LPXH4' AND (d.ios=1 OR d.ipados=1) AND d.apns_environment=json_extract(p.original_json,'$.apns_environment'))`;

export function pairedMobileReleaseEligibilitySQL(authority?: string) {
 return authority
  ? `(${ordinaryPairedMobileDistributionSQL} OR ${projectMobilePairedSQL(authority)})`
  : ordinaryPairedMobileDistributionSQL;
}

interface CurrentDistributionSubject {
 readonly original: {readonly platform: "ios" | "ipados"; readonly apns_environment: ApnsEnvironment};
 readonly assertedBundleVersion: string;
 readonly expiresAt: number;
}
interface Distribution {
 candidate_sha: string;
 artifact_sha256: string;
 signed_receipt_sha256: string;
 receipt_json: string;
}

/** Read already verified project-level evidence. Runtime never calls GitHub
 * and a caller-supplied digest cannot fill a missing protected catalog row. */
export async function selectOrdinarySignedDistribution(db: D1Database, witness: CurrentDistributionSubject, now = Date.now) {
 const {platform, apns_environment: environment} = witness.original;
 const {assertedBundleVersion: build, expiresAt} = witness;
 const distribution = environment === "sandbox" ? "development" : "testflight";
 need((platform === "ios" || platform === "ipados") && (environment === "sandbox" || environment === "production") &&
  /^[1-9][0-9]{0,19}$/.test(build) && now() < expiresAt, unavailable, 503);
 const family = platform === "ios" ? "ios" : "ipados";
 const found = await db.prepare(`SELECT d.candidate_sha,d.artifact_sha256,d.signed_receipt_sha256,d.receipt_json
  FROM ordinary_host_wake_distributions d
  WHERE d.bundle_id=? AND d.team_id=? AND d.build=? AND d.distribution=? AND d.apns_environment=? AND d.${family}=1 AND d.retired=0
   AND NOT EXISTS(SELECT 1 FROM ordinary_host_wake_distributions other WHERE other.bundle_id=d.bundle_id
    AND other.team_id=d.team_id AND other.build=d.build AND other.distribution=d.distribution AND other.apns_environment=d.apns_environment
    AND other.${family}=1 AND other.retired=0 AND other.candidate_sha<>d.candidate_sha)
  ORDER BY length(d.run_id) DESC,d.run_id DESC,length(d.run_attempt) DESC,d.run_attempt DESC LIMIT 1`)
  .bind(bundle,team,build,distribution,environment).first<Distribution>();
 need(found, unavailable, 503);
 const parsed = parseStrictJson(found.receipt_json);
 need(parsed !== null && typeof parsed === "object" && !Array.isArray(parsed), unavailable, 503);
 const receipt = parsed as Record<string, unknown>;
 const families = receipt.device_families;
 const entitlement = environment === "sandbox" ? "development" : "production";
 need(canonical(receipt) === found.receipt_json && await sha256Hex(found.receipt_json) === found.signed_receipt_sha256 &&
  receipt.schema_version === 1 && receipt.kind === "ordinary_host_wake_signed_distribution_v1" &&
  receipt.signed_artifact_sha256 === found.artifact_sha256 && receipt.candidate_sha === found.candidate_sha &&
  receipt.distribution === distribution && receipt.aps_environment_entitlement === entitlement &&
  receipt.app_attest_environment_entitlement === entitlement && receipt.signed_bundle_id === bundle &&
  receipt.signed_team_id === team && receipt.signed_bundle_build === build &&
  Array.isArray(families) && families.includes(platform === "ios" ? 1 : 2) && now() < expiresAt, unavailable, 503);
 return Object.freeze({team, bundle, platform, environment, build, distribution, signedArtifactSha256: found.artifact_sha256,
  signedEnvironmentReceiptSha256: found.signed_receipt_sha256,
  canonicalReceiptJSON: found.receipt_json,
  activitykitUpdateScope: receipt.activitykit_update_scope === ACTIVITY_UPDATE_SCOPE ? ACTIVITY_UPDATE_SCOPE : null,
  activitykitPlaybackUpdateScope: receipt.activitykit_playback_update_scope === ACTIVITY_PLAYBACK_SCOPE ? ACTIVITY_PLAYBACK_SCOPE : null});
}

export interface OrdinaryHostWakeProvider extends ProviderConfiguration {
 readonly environment: ApnsEnvironment;
 readonly topic: string;
}

/** Select an independently assigned project APNs provider for the proven
 * distribution. No default environment, cross-slot substitution, JWT export
 * to clients or readiness signal follows from a merely configured slot. */
export function selectOrdinaryProviderFamily(release: Awaited<ReturnType<typeof selectOrdinarySignedDistribution>>,
 providers: Readonly<Partial<Record<ApnsEnvironment, OrdinaryHostWakeProvider>>>, now = Date.now) {
 const configuration = providers[release.environment];
 need(configuration?.environment === release.environment && configuration.topic === release.bundle &&
  configuration.APNS_TEAM_ID === release.team, unavailable, 503);
 return openRealmProvider(release.environment, configuration, now);
}

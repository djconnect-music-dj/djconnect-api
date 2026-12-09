import {sha256Hex} from "../crypto";
import {closed} from "../surface-push/issuer-wire";
import {canonical, need, parseStrictJson} from "../surface-push/wire";

const unavailable = "ordinary_macos_development_distribution_unavailable";
const hex64 = /^[a-f0-9]{64}$/;
export const nativeMacAttestationProfile = "macos_sandbox_apns_production_app_attest_v1" as const;
const legacyKind = "ordinary_mac_alert_signed_distribution_v1";
const profileKind = "ordinary_mac_alert_signed_distribution_v2";
const macMini40589Source = "545deabe87b5f4714ac77fa3209c4d38ef6c0957";
const macMini40589Manifest = "release-apple-internal-4.1.21-40589-mac-mini";
export const ordinaryMacBundle = "dev.djconnect.mac";
export const ordinaryMacTeam = "ZEML4LPXH4";
const fields = ["schema_version","kind","candidate_sha","signed_artifact_sha256","signed_executable_sha256",
 "signed_bundle_id","signed_team_id","signed_bundle_build","distribution","apns_environment",
 "aps_environment_entitlement","app_attest_environment_entitlement","mac_app_attest_opt_in"] as const;

const unambiguous = `NOT EXISTS(SELECT 1 FROM ordinary_macos_alert_distributions competing
 WHERE competing.build=d.build AND competing.retired=0
 AND (json_extract(competing.receipt_json,'$.candidate_sha') IS NOT json_extract(d.receipt_json,'$.candidate_sha')
   OR json_extract(competing.intake_provenance_json,'$.unsigned_artifact_sha256')
       IS NOT json_extract(d.intake_provenance_json,'$.unsigned_artifact_sha256')))`;

const legacyDistribution = `json_type(d.receipt_json,'$.attestation_profile') IS NULL
 AND json_extract(d.receipt_json,'$.kind')='${legacyKind}'
 AND json_extract(d.receipt_json,'$.app_attest_environment_entitlement')='development'`;
const profiledDistribution = `d.build='40589'
 AND json_extract(d.receipt_json,'$.candidate_sha')='${macMini40589Source}'
 AND json_extract(d.receipt_json,'$.kind')='${profileKind}'
 AND json_extract(d.receipt_json,'$.attestation_profile')='${nativeMacAttestationProfile}'
 AND json_type(d.receipt_json,'$.app_attest_environment_entitlement')='null'
 AND json_extract(d.intake_provenance_json,'$.manifest_id')='${macMini40589Manifest}'
 AND json_extract(d.intake_provenance_json,'$.target_device')='macmini'`;

/** This fragment selects a release row, never a recipient or signing key. */
export const ordinaryMacCatalog = (profile: typeof nativeMacAttestationProfile | undefined) =>
 `FROM ordinary_macos_alert_distributions d WHERE ?='sandbox' AND d.retired=0 AND ${unambiguous}
   AND (${profile === nativeMacAttestationProfile ? profiledDistribution : legacyDistribution})`;

/** Bind the original signed profile to its retained distribution throughout delivery and renewal. */
export const ordinaryPairedMacDistributionSQL = `(json_extract(p.original_json,'$.client_type')='macos'
 AND json_extract(p.original_json,'$.apns_environment')='sandbox'
 AND EXISTS(SELECT 1 FROM ordinary_macos_alert_distributions d WHERE d.signed_receipt_sha256=p.distribution_receipt_sha256
 AND d.retired=0 AND ${unambiguous} AND (
  (json_type(p.original_json,'$.attestation_profile') IS NULL AND ${legacyDistribution})
  OR (json_extract(p.original_json,'$.attestation_profile')='${nativeMacAttestationProfile}' AND ${profiledDistribution}))))`;

/** Called after Apple's assertion proves the host build. The caller cannot
 * supply evidence bytes or substitute a Widget extension, host-wake grant,
 * filesystem signature, realm, or receipt for a different build. */
export async function selectOrdinaryMacSignedDistribution(db:D1Database,realm:unknown,signedBuild:unknown,expiresAt:number,now=Date.now, profile?: typeof nativeMacAttestationProfile) {
 need(realm==="sandbox" && typeof signedBuild==="string" && /^[1-9][0-9]{0,19}$/.test(signedBuild)
  && Number.isSafeInteger(expiresAt) && now()<expiresAt,unavailable,503);
 const row=await db.prepare(`SELECT d.signed_receipt_sha256,d.receipt_json ${ordinaryMacCatalog(profile)} AND d.build=? ORDER BY d.signed_receipt_sha256 LIMIT 1`)
  .bind(realm,signedBuild).first<{signed_receipt_sha256:string;receipt_json:string}>();
 need(row && row.receipt_json.length<=4096,unavailable,503);
 const parsed=parseStrictJson(row.receipt_json);
 closed(parsed,profile === nativeMacAttestationProfile ? [...fields,"attestation_profile"] : fields);
 need(parsed.schema_version===(profile === nativeMacAttestationProfile ? 2 : 1) && parsed.kind===(profile === nativeMacAttestationProfile ? profileKind : legacyKind)
   && parsed.signed_bundle_id===ordinaryMacBundle && parsed.signed_team_id===ordinaryMacTeam
   && parsed.signed_bundle_build===signedBuild && parsed.distribution==="development"
   && parsed.apns_environment==="sandbox" && parsed.aps_environment_entitlement==="development"
   && parsed.mac_app_attest_opt_in==="CDhash"
   && (profile === nativeMacAttestationProfile
     ? parsed.attestation_profile===profile && parsed.app_attest_environment_entitlement===null
       && parsed.candidate_sha===macMini40589Source && signedBuild==="40589"
     : parsed.app_attest_environment_entitlement==="development")
   && typeof parsed.signed_artifact_sha256==="string" && hex64.test(parsed.signed_artifact_sha256)
   && typeof parsed.signed_executable_sha256==="string" && hex64.test(parsed.signed_executable_sha256)
   && typeof parsed.candidate_sha==="string" && /^[a-f0-9]{40}$/.test(parsed.candidate_sha)
   && canonical(parsed)===row.receipt_json && await sha256Hex(row.receipt_json)===row.signed_receipt_sha256
   && now()<expiresAt,unavailable,503);
 return Object.freeze({signedEnvironmentReceiptSha256:row.signed_receipt_sha256});
}

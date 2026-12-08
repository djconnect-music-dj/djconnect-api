import {sha256Hex} from "../crypto";
import {closed} from "../surface-push/issuer-wire";
import {canonical, need, parseStrictJson} from "../surface-push/wire";

const unavailable = "ordinary_macos_development_distribution_unavailable";
const hex64 = /^[a-f0-9]{64}$/;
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

/** This fragment selects a release row, never a recipient or signing key. */
export const ordinaryMacCatalog = `FROM ordinary_macos_alert_distributions d WHERE ?='sandbox' AND d.retired=0 AND ${unambiguous}`;

/** Only verified, current Mac development authority. Use with retained pair p;
 * no mobility from macOS to a mobile catalog or from sandbox to production. */
export const ordinaryPairedMacDistributionSQL = `(json_extract(p.original_json,'$.client_type')='macos'
 AND json_extract(p.original_json,'$.apns_environment')='sandbox'
 AND EXISTS(SELECT 1 FROM ordinary_macos_alert_distributions d WHERE d.signed_receipt_sha256=p.distribution_receipt_sha256
 AND d.retired=0 AND ${unambiguous}))`;

/** Called after Apple's assertion proves the host build. The caller cannot
 * supply evidence bytes or substitute a Widget extension, host-wake grant,
 * filesystem signature, realm, or receipt for a different build. */
export async function selectOrdinaryMacSignedDistribution(db:D1Database,realm:unknown,signedBuild:unknown,expiresAt:number,now=Date.now) {
 need(realm==="sandbox" && typeof signedBuild==="string" && /^[1-9][0-9]{0,19}$/.test(signedBuild)
  && Number.isSafeInteger(expiresAt) && now()<expiresAt,unavailable,503);
 const row=await db.prepare(`SELECT d.signed_receipt_sha256,d.receipt_json ${ordinaryMacCatalog} AND d.build=? ORDER BY d.signed_receipt_sha256 LIMIT 1`)
  .bind(realm,signedBuild).first<{signed_receipt_sha256:string;receipt_json:string}>();
 need(row && row.receipt_json.length<=4096,unavailable,503);
 const parsed=parseStrictJson(row.receipt_json);
 closed(parsed,fields);
 need(parsed.schema_version===1 && parsed.kind==="ordinary_mac_alert_signed_distribution_v1"
   && parsed.signed_bundle_id===ordinaryMacBundle && parsed.signed_team_id===ordinaryMacTeam
   && parsed.signed_bundle_build===signedBuild && parsed.distribution==="development"
   && parsed.apns_environment==="sandbox" && parsed.aps_environment_entitlement==="development"
   && parsed.app_attest_environment_entitlement==="development" && parsed.mac_app_attest_opt_in==="CDhash"
   && typeof parsed.signed_artifact_sha256==="string" && hex64.test(parsed.signed_artifact_sha256)
   && typeof parsed.signed_executable_sha256==="string" && hex64.test(parsed.signed_executable_sha256)
   && typeof parsed.candidate_sha==="string" && /^[a-f0-9]{40}$/.test(parsed.candidate_sha)
   && canonical(parsed)===row.receipt_json && await sha256Hex(row.receipt_json)===row.signed_receipt_sha256
   && now()<expiresAt,unavailable,503);
 return Object.freeze({signedEnvironmentReceiptSha256:row.signed_receipt_sha256});
}

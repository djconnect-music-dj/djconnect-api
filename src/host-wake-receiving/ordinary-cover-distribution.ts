import {projectMobileRowsSQL} from "../native-push/project-release-runtime";
/** A project descriptor is distribution evidence only. A silent cover refresh
 * also requires an already registered private Activity on the very same
 * installation, paired transport, consent, session and original read grant.
 * Recheck that relation inside each claiming statement, including dispatch. */
import {activityDistributions,selectActivityDistribution,sqlNow} from "../live-activity/ordinary-dispatch-support";
import {ACTIVITY_PLAYBACK_SCOPE,selectOrdinarySignedDistribution} from "./ordinary-distribution";

type Subject=Parameters<typeof selectOrdinarySignedDistribution>[1];

export async function selectWakeDistribution(db:D1Database,witness:Subject,now:()=>number,
 signal:AbortSignal,catalog?:string,expected?:string) {
 const {platform,apns_environment}=witness.original;
 if (!catalog || apns_environment!=="sandbox") return selectOrdinarySignedDistribution(db,witness,now);
 const selected=await selectActivityDistribution(db,{platform,apns_environment,update_scope:ACTIVITY_PLAYBACK_SCOPE},
  witness.assertedBundleVersion,witness.expiresAt,signal,now,catalog,expected);
 return {...selected,platform,bundle:"dev.djconnect.ios",distribution:"development",build:witness.assertedBundleVersion} as const;
}

// p is the current native pair, d the exact release receipt. Only the
// protected project path needs the extra private Activity relationship.
export function currentCover(catalog:string|undefined,source:"w.original_json"|"a.witness_json") {
 if (!catalog) return "d.retired=0";
 return `d.retired=0 AND (d.project_platform IS NULL OR (
  d.project_platform=json_extract(${source},'$.platform')
  AND json_extract(${source},'$.apns_environment')='sandbox'
  AND json_extract(p.original_json,'$.client_type')='ios'
  AND json_extract(p.original_json,'$.apns_environment')='sandbox'
  AND p.distribution_receipt_sha256 IN (
   SELECT signed_receipt_sha256 FROM ordinary_host_wake_distributions WHERE retired=0 AND bundle_id='dev.djconnect.ios'
    AND team_id='ZEML4LPXH4' AND (ios=1 OR ipados=1) AND apns_environment='sandbox'
   UNION ALL SELECT signed_receipt_sha256 FROM (${projectMobileRowsSQL(catalog)}))
  AND EXISTS(SELECT 1 FROM ordinary_activity_targets cover
   JOIN ordinary_activity_roles cr ON cr.credential_id=cover.credential_id AND cr.transport_operation_id=cover.transport_operation_id
   WHERE (cover.credential_id=p.credential_id AND cover.transport_operation_id=p.operation_id AND cr.apple_key_sha256=p.apple_key_sha256)
    AND (cover.distribution_receipt_sha256=d.signed_receipt_sha256 AND cover.expires_at_ms>${sqlNow}
    AND cover.expires_at_ms<=d.project_expires_at AND length(cover.token_ciphertext)>0 AND length(cover.token_nonce)>0)
    AND (json_extract(cover.original_json,'$.platform')=d.project_platform
    AND json_extract(cover.original_json,'$.apns_environment')='sandbox'
    AND json_extract(cover.original_json,'$.update_scope')='${ACTIVITY_PLAYBACK_SCOPE}')
    AND cover.session_binding_sha256=json_extract(${source},'$.session_binding_sha256')
    AND cover.consent_generation=json_extract(${source},'$.consent_generation')
    AND json_extract(cover.original_json,'$.original_authorize_request_sha256')=json_extract(${source},'$.original_authorize_request_sha256')
    AND NOT EXISTS(SELECT 1 FROM ordinary_activity_consent_withdrawals v WHERE v.credential_id=cover.credential_id
     AND v.transport_operation_id=cover.transport_operation_id AND v.consent_generation=cover.consent_generation)
    AND NOT EXISTS(SELECT 1 FROM ordinary_activity_end_attempts e WHERE e.credential_id=cover.credential_id
     AND e.transport_operation_id=cover.transport_operation_id AND e.activity_id=cover.activity_id AND e.state<>'pending')
  )))`;
}

export function currentDistribution(catalog?:string) {
 return `EXISTS(SELECT 1 FROM ${activityDistributions(catalog)} d WHERE d.signed_receipt_sha256=?
  AND ${currentCover(catalog,"w.original_json")})`;
}

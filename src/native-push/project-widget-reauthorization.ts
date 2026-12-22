import {canonical, need} from "../surface-push/wire";
import type {Enrolment} from "../surface-push/issuer-wire";
import {projectWidgetReleaseFence,projectWidgetRole,verifyProjectWidgetRole} from "./project-widget-role";

const denied="native_project_widget_reauthorization_unavailable";
const buildPattern=/^[1-9][0-9]{0,19}$/;

type Prior={
 delegation_id:string; descriptor_digest:string; signed_build:string; authority:string; platform:string;
 generation:number; device_binding:string; owner_binding:string; grant_binding:string; source_binding:string;
 binding_id:string; approval_reference:string; install_id:string; policy_json:string;
};
const priorWhere=`b.credential_id=? AND b.native_operation_id=? AND b.authority=? AND b.platform=?
 AND d.revoked_at IS NULL AND d.id=b.delegation_id AND d.enrol_operation_id=b.enrol_operation_id AND d.scope_digest=b.scope_digest`;
const sameBinding=(p:Prior,d:Enrolment)=>d.device_binding===p.device_binding&&d.owner_binding===p.owner_binding&&
 d.grant_binding===p.grant_binding&&d.source_binding===p.source_binding&&d.binding_id===p.binding_id&&
 d.approval_reference===p.approval_reference&&d.install_id===p.install_id&&d.delegation_id!==p.delegation_id;

export async function selectProjectWidgetReauthorization(db:D1Database,authority:string|null,credential:string,
 operation:string,platform:unknown,targetBuild:unknown,delegation:Enrolment,signal:AbortSignal) {
 const p=delegation.policy,role=projectWidgetRole(platform,p.apns_environment);
 need(authority&&role&&typeof targetBuild==="string"&&buildPattern.test(targetBuild)&&
  p.platform===role.targetPlatform&&p.apns_environment===role.apnsEnvironment&&p.token_role==="widget"&&
  p.target.widget_kind===role.kind&&p.target.app_bundle_id===role.bundleId&&
  p.target.extension_bundle_id===role.extensionBundle,denied,403);
 const identity=[credential,operation,authority,role.platform];
 const prior=await db.prepare(`SELECT b.delegation_id,b.descriptor_digest,b.signed_build,b.authority,b.platform,b.generation,
  d.device_binding,d.owner_binding,d.grant_binding,d.source_binding,d.binding_id,d.approval_reference,d.install_id,d.policy_json
  FROM native_installation_project_widget_roles b JOIN surface_push_delegations d ON d.id=b.delegation_id
  WHERE ${priorWhere}`).bind(...identity).first<Prior>();
 need(prior&&Number.isSafeInteger(prior.generation)&&prior.generation>=0&&prior.generation<Number.MAX_SAFE_INTEGER&&buildPattern.test(prior.signed_build)&&BigInt(targetBuild)>=BigInt(prior.signed_build)&&
  sameBinding(prior,delegation)&&!signal.aborted,denied,403);
 const oldPolicy=JSON.parse(prior.policy_json) as typeof p;
 need(Number.isSafeInteger(oldPolicy.max_operations)&&p.max_operations<=oldPolicy.max_operations&&
  Number.isSafeInteger(oldPolicy.max_events)&&p.max_events<=oldPolicy.max_events&&
  Number.isSafeInteger(oldPolicy.max_challenges)&&p.max_challenges<=oldPolicy.max_challenges,denied,403);
 // Require an unretired and unambiguous predecessor, not a future release
 // authorizing an abandoned key. An expired delegation may renew while its
 // original Apple evidence and both signed releases remain current.
 const old=await verifyProjectWidgetRole(db,authority,role.platform,prior.signed_build,signal,p.apns_environment);
 const next=await verifyProjectWidgetRole(db,authority,role.platform,targetBuild,signal,p.apns_environment);
 need(old.descriptorDigest===prior.descriptor_digest&&p.original_grant_expires_at_ms<=next.expiresAtMs&&
  (targetBuild!==prior.signed_build||next.descriptorDigest===prior.descriptor_digest)&&!signal.aborted,denied,403);
 const previous=projectWidgetReleaseFence(old,Date.now()), successor=projectWidgetReleaseFence(next,p.original_grant_expires_at_ms);
 const claim={authority,platform:role.platform,prior_delegation_id:prior.delegation_id,
  prior_descriptor_digest:prior.descriptor_digest,prior_build:prior.signed_build,prior_generation:prior.generation,
  descriptor_digest:next.descriptorDigest,signed_build:targetBuild};
 return {
  prior,old,next,role,claimJSON:canonical(claim),
  sql:`EXISTS(SELECT 1 FROM native_installation_project_widget_roles b JOIN surface_push_delegations d ON d.id=b.delegation_id
   WHERE ${priorWhere} AND b.delegation_id=? AND b.descriptor_digest=? AND b.signed_build=? AND b.generation=?
    AND d.device_binding=? AND d.owner_binding=? AND d.grant_binding=? AND d.source_binding=?
    AND d.binding_id=? AND d.approval_reference=? AND d.install_id=? AND d.policy_json=?)
   AND (${previous.sql}) AND (${successor.sql})`,
  values:[...identity,prior.delegation_id,prior.descriptor_digest,prior.signed_build,prior.generation,
   prior.device_binding,prior.owner_binding,prior.grant_binding,prior.source_binding,prior.binding_id,
   prior.approval_reference,prior.install_id,prior.policy_json,...previous.values,...successor.values],
 };
}

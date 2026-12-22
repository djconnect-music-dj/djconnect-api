/** Exact first-key and signed-project role read. This does not mint a grant,
 * reserve a challenge, authorize dispatch or verify a successor assertion. */
import {sha256Hex} from "../crypto";
import {bytes,closed} from "../surface-push/issuer-wire";
import {canonical,need,SurfaceError} from "../surface-push/wire";
import {readFirstKeyBody} from "./first-key-service";
import {installationNativePolicy,widgetInstallationTarget} from "./installation-policy";
import {authenticateInstallation} from "./installation-publisher";
import {projectReleaseAuthority,type ProjectReleaseRuntimeConfig} from "./project-release-runtime";
import {projectMacWidgetApplePolicy,projectWidgetRole,projectWidgetReleaseFence,verifyProjectWidgetRole} from "./project-widget-role";
import type {AppEnv} from "../types";

export const projectMacWidgetRoleStatusPath="/v1/push/native/installation/issuer/project-widget-role/status";
const domain="DJC-MAC-PROJECT-WIDGET-ROLE-STATUS-V1";
const unavailable="native_project_widget_role_unavailable";
const digestPattern=/^[a-f0-9]{64}$/;
const decimal=/^[1-9][0-9]{0,19}$/;
const operation=/^[A-Za-z0-9_-]{1,128}$/;
const sqlNow="CAST(unixepoch('subsec')*1000 AS INTEGER)";
const headers={"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
export const projectMacWidgetRoleStatusSigningBytes=(receipt:unknown,publication:string,build:string,nonce:string)=>
 Uint8Array.from(new TextEncoder().encode(canonical([domain,"POST",projectMacWidgetRoleStatusPath,receipt,publication,build,nonce])));

export const projectMobileWidgetRoleStatusSigningBytes=(receipt:unknown,publication:string,build:string,nonce:string,
 platform:"ios"|"ipados"|"watchos",realm:"sandbox"|"production")=>
 Uint8Array.from(new TextEncoder().encode(canonical(["DJC-MOBILE-PROJECT-WIDGET-ROLE-STATUS-V1","POST",
  projectMacWidgetRoleStatusPath,receipt,publication,build,nonce,platform,realm])));

interface CurrentRole {
 key_spki:string;
 apple_build:string;
 mac_measurement:string|null;
 evidence_until:number;
 status_until:number;
 original_deadline:number;
 publication_deadline:number;
 consent_revision:number;
 pair_binding:string;
 linked_delegation:string|null;
 linked_build:string|null;
 linked_descriptor:string|null;
 linked_generation:number|null;
 linked_grant:string|null;
 linked_source:string|null;
}

// A fresh key needs its original live publication. A linked key instead
// requires its current, durable, identity- and revision-bound publication.
// A publication's initial request deadline is not a new lifetime for a grant.
const currentRoleSQL=`SELECT k.key_spki,json_extract(k.apple_assertion_policy_json,'$.bundle_version') apple_build,
 json_extract(k.apple_assertion_policy_json,'$.mac_cdhash_sha256') mac_measurement,
 k.apple_evidence_expires_at_ms evidence_until,k.apple_status_expires_at_ms status_until,k.expires_at_ms original_deadline,
 p.request_expires_at_ms publication_deadline,p.consent_revision,p.pair_binding,
 b.delegation_id linked_delegation,b.signed_build linked_build,b.descriptor_digest linked_descriptor,b.generation linked_generation,
 d.grant_binding linked_grant,d.source_binding linked_source
 FROM native_installation_first_key k
 JOIN install_tokens i ON i.id=k.credential_id AND i.token_hash=? AND i.ha_install_id=? AND i.disabled=0
 JOIN native_installation_pair_publications p ON p.credential_id=k.credential_id AND p.operation_id=?
 LEFT JOIN native_installation_project_widget_roles b ON b.credential_id=k.credential_id AND b.native_operation_id=k.operation_id
 LEFT JOIN surface_push_delegations d ON d.id=b.delegation_id AND d.scope_digest=b.scope_digest AND d.enrol_operation_id=b.enrol_operation_id AND d.revoked_at IS NULL
 WHERE k.credential_id=? AND k.operation_id=? AND k.receipt=? AND k.policy_id=? AND k.retired=0
 AND k.apple_key_id_b64 IS NOT NULL AND k.apple_public_key_spki_b64 IS NOT NULL
 AND k.apple_evidence_expires_at_ms>${sqlNow} AND k.apple_status_expires_at_ms>${sqlNow}
 AND json_extract(k.apple_assertion_policy_json,'$.app_identifier')=?
 AND json_extract(k.apple_assertion_policy_json,'$.launch_validation_category_b64')=?
 AND ((?='macos' AND json_extract(k.apple_assertion_policy_json,'$.verified_app_attest_environment')='production')
   OR (? IN ('ios','watchos') AND json_type(k.apple_assertion_policy_json,'$.verified_app_attest_environment') IS NULL))
 AND json_extract(k.apple_assertion_policy_json,'$.profile')='host_wake_apple_assertion_properties_v2'
 AND json_extract(k.original_request,'$.pairing_generation')=p.pairing_generation
 AND json_extract(k.original_request,'$.pair_binding')=p.pair_binding
 AND json_extract(k.original_request,'$.owner_binding')=p.owner_binding
 AND json_extract(k.original_request,'$.device_binding')=p.device_binding
 AND json_extract(k.original_request,'$.core_key_thumbprint')=p.core_key_thumbprint
 AND NOT EXISTS(SELECT 1 FROM native_installation_key_retirements r
  WHERE r.credential_id=k.credential_id AND r.pair_binding=p.pair_binding)
 AND NOT EXISTS(SELECT 1 FROM native_installation_consent_withdrawals w
  WHERE w.credential_id=k.credential_id AND w.pair_binding=p.pair_binding AND w.through_revision>=p.consent_revision)
 AND (
  (b.delegation_id IS NULL AND p.operation_id=k.operation_id AND p.request_expires_at_ms>${sqlNow} AND k.expires_at_ms>${sqlNow}
   AND NOT EXISTS(SELECT 1 FROM native_installation_surface_bindings prior
    WHERE prior.credential_id=k.credential_id AND prior.native_operation_id=k.operation_id))
  OR (b.authority=? AND b.profile=? AND b.platform=? AND b.target_platform=?
   AND b.parent_bundle=? AND b.extension_bundle=? AND json_extract(d.policy_json,'$.apns_environment')=?
   AND b.widget_kind=? AND b.roles_json=?
   AND EXISTS(SELECT 1 FROM native_installation_surface_bindings n JOIN surface_push_delegations d ON d.id=n.delegation_id
    WHERE n.delegation_id=b.delegation_id AND n.scope_digest=b.scope_digest AND n.credential_id=k.credential_id
     AND n.credential_hash=i.token_hash AND n.ha_install_id=i.ha_install_id AND n.native_operation_id=k.operation_id
     AND n.native_receipt_json=k.receipt AND n.publication_operation_id=p.operation_id AND n.pair_binding=p.pair_binding
     AND n.consent_revision=p.consent_revision AND d.scope_digest=b.scope_digest AND d.enrol_operation_id=b.enrol_operation_id
     AND d.revoked_at IS NULL
     AND ((b.generation=0 AND b.signed_build=json_extract(k.apple_assertion_policy_json,'$.bundle_version'))
      OR EXISTS(SELECT 1 FROM native_project_widget_rotation_commits c
       WHERE c.delegation_id=b.delegation_id AND c.credential_id=b.credential_id AND c.native_operation_id=b.native_operation_id
        AND c.authority=b.authority AND c.descriptor_digest=b.descriptor_digest AND c.signed_build=b.signed_build
        AND c.generation=b.generation AND c.committed=1 AND c.apple_counter=k.apple_counter AND c.apple_counter_claim=k.apple_counter_claim)))
  )
 )`;

export function createProjectMacWidgetRoleStatus(env:AppEnv&ProjectReleaseRuntimeConfig,current:()=>boolean) {
 return async(request:Request)=>{
  try {
   need(request.method==="POST"&&request.url==="https://api.djconnect.dev"+projectMacWidgetRoleStatusPath&&
    !request.headers.has("origin")&&!request.headers.has("cookie"),unavailable,404);
   const authority=projectReleaseAuthority(env),db=env.DB;
   need(authority&&current(),unavailable,403);
   const started=Date.now(),signal=AbortSignal.any([request.signal,AbortSignal.timeout(5_000)]);
   const now=()=>{
    const at=Date.now();
    need(!signal.aborted&&at>=started&&at<started+5_000&&current()&&env.DB===db&&projectReleaseAuthority(env)===authority,
     unavailable,403);
    return at;
   };
   const credential=await authenticateInstallation(request,db,()=>!signal.aborted&&current()&&
    env.DB===db&&projectReleaseAuthority(env)===authority);
   const input=await readFirstKeyBody(request,8192,true);
   const mobile=input!==null&&typeof input==="object"&&Object.hasOwn(input,"project_release_platform");
   closed(input,["contract_version","first_key_receipt","publication_operation_id","project_release_build","nonce","core_signature_b64url",
    ...(mobile?["project_release_platform","apns_environment"]:[])]);
   const platform=mobile?input.project_release_platform:"macos",realm=mobile?input.apns_environment:"sandbox";
   need((mobile?(platform==="ios"||platform==="ipados"||platform==="watchos"):platform==="macos")&&
    (realm==="sandbox"||realm==="production"),unavailable,403);
   const role=projectWidgetRole(platform,realm);
   need(role&&role.role===(platform==="watchos"?"watch_smart_stack":"widgetkit"),unavailable,403);
   const policy=mobile?widgetInstallationTarget(role.targetPlatform,realm)!.apple:projectMacWidgetApplePolicy;
   need(policy.app_attest_environment===role.appAttestEnvironment,unavailable,403);
   const {publication_operation_id:publication,project_release_build:build,nonce,core_signature_b64url:signature}=input;
   need(input.contract_version===1&&typeof publication==="string"&&operation.test(publication)&&typeof build==="string"&&decimal.test(build)
    &&typeof nonce==="string"&&typeof signature==="string",unavailable,403);
   bytes(nonce,32);
   need(input.first_key_receipt!==null&&typeof input.first_key_receipt==="object"&&!Array.isArray(input.first_key_receipt),unavailable,403);
   const receipt=input.first_key_receipt as Record<string,unknown>,receiptJSON=canonical(receipt);
   need(receipt.install_credential_id===credential.id&&receipt.state==="registered"&&receipt.key_revision===1&&
    typeof receipt.operation_id==="string"&&operation.test(receipt.operation_id),unavailable,403);
   const values=[credential.token_hash,credential.ha_install_id,publication,credential.id,receipt.operation_id,receiptJSON,
    installationNativePolicy.id,policy.app_identifier,policy.launch_validation_category_b64,role.targetPlatform,role.targetPlatform,
    authority,role.profile,role.platform,role.targetPlatform,role.bundleId,role.extensionBundle,role.apnsEnvironment,role.kind,canonical([role.role])];
   const row=await db.prepare(currentRoleSQL).bind(...values).first<CurrentRole>();
   need(row&&decimal.test(row.apple_build),unavailable,403);
   const predecessor=row.linked_build;
   need(predecessor===null?row.linked_grant===null&&row.linked_source===null:
    typeof row.linked_grant==="string"&&digestPattern.test(row.linked_grant)&&typeof row.linked_source==="string"&&digestPattern.test(row.linked_source),unavailable,403);
   need(predecessor===null?build===row.apple_build:decimal.test(predecessor)&&BigInt(build)>=BigInt(predecessor),unavailable,403);
   const publicKey=await crypto.subtle.importKey("spki",Uint8Array.from(atob(row.key_spki),c=>c.charCodeAt(0)),
    {name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
   need(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},publicKey,bytes(signature,64),
    role.platform==="macos"?projectMacWidgetRoleStatusSigningBytes(receipt,publication,build,nonce):
     projectMobileWidgetRoleStatusSigningBytes(receipt,publication,build,nonce,role.platform,realm)),unavailable,403);
   const at=now();
   const target=await verifyProjectWidgetRole(db,authority,role.platform,build,signal,realm);
   const previous=predecessor===null?null:await verifyProjectWidgetRole(db,authority,role.platform,predecessor,signal,realm);
   if(row.mac_measurement!==null){
    need(role.platform==="macos"&&typeof row.mac_measurement==="string"&&digestPattern.test(row.mac_measurement)&&
     target.macCDHashSha256!==undefined&&(build!==row.apple_build||target.macCDHashSha256===row.mac_measurement)&&
     (predecessor!==row.apple_build||previous?.macCDHashSha256===row.mac_measurement),unavailable,403);
   }
   need(!previous||(previous.descriptorDigest===row.linked_descriptor&&
    (predecessor!==build||target.descriptorDigest===previous.descriptorDigest)),unavailable,403);
   const grantExpiry=Math.min(row.evidence_until,row.status_until,target.expiresAtMs);
   const replyExpiry=Math.min(started+5_000,grantExpiry,previous?.expiresAtMs??Infinity,
    predecessor===null?Math.min(row.original_deadline,row.publication_deadline):Infinity);
   need(Number.isSafeInteger(grantExpiry)&&Number.isSafeInteger(replyExpiry)&&replyExpiry>at,unavailable,403);
   const digest=await sha256Hex(receiptJSON);
   const targetFence=projectWidgetReleaseFence(target,grantExpiry);
   const priorFence=previous&&projectWidgetReleaseFence(previous,replyExpiry);
   const final=await db.prepare(currentRoleSQL+` AND (${targetFence.sql})${priorFence?` AND (${priorFence.sql})`:""}`)
    .bind(...values,...targetFence.values,...(priorFence?.values??[])).first<CurrentRole>();
   need(final&&canonical(final)===canonical(row)&&now()<replyExpiry,unavailable,403);
   return Response.json({contract_version:1,role:role.role,platform:role.platform,project_release_build:build,apns_environment:realm,
    app_attest_environment:role.appAttestEnvironment,first_key_receipt_sha256:digest,release_descriptor_sha256:target.descriptorDigest,
    expires_at_ms:replyExpiry,grant_expires_at_ms:grantExpiry,publication_operation_id:publication,nonce,
    prior_grant_binding:row.linked_grant,prior_source_binding:row.linked_source},{headers});
  }catch(error){
   return Response.json({error:unavailable},{status:error instanceof SurfaceError?error.status:503,headers});
  }
 };
}

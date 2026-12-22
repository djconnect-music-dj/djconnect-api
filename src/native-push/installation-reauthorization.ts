import {projectReleaseAuthority,type ProjectReleaseRuntimeConfig} from "./project-release-runtime";
import {selectProjectWidgetReauthorization} from "./project-widget-reauthorization";
import {projectMacWidgetApplePolicy,projectWidgetRoleVersion} from "./project-widget-role";
/** Genuine saved-key Widget reauthorization; no first-key replay or HostWake authority. */
import type { AppEnv } from "../types";
import { base64Url, sha256Hex } from "../crypto";
import { canonical, need, SurfaceError } from "../surface-push/wire";
import { bytes, closed, enrolment, ISSUER_VERSION, thumbprint, type Enrolment } from "../surface-push/issuer-wire";
import { readFirstKeyBody } from "./first-key-service";
import { authenticateInstallation } from "./installation-publisher";
import { installationNativePolicy, widgetInstallationTarget } from "./installation-policy";
import { verifyNativeAssertionCrypto } from "../../coordinator/host-app-wake-receiving/native-assertion-crypto";
import { isAppleBuildAtLeast } from "../../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
export const reauthorizationPrefix = "/v1/push/native/installation/issuer/reauthorize/";
export const reauthorizationVersion = "djc-installation-widget-reauthorization/1";
const sqlNow = "CAST(unixepoch('subsec')*1000 AS INTEGER)";
const headers = {"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
interface NativeKey {
 key_spki:string; original_request:string; apple_key_id_b64:string; apple_public_key_spki_b64:string;
 apple_assertion_policy_json:string; apple_counter:number; apple_evidence_expires_at_ms:number;
 apple_status_expires_at_ms:number; request_expires_at_ms:number; consent_revision:number;
}
interface ChallengeRow {id:string;request_json:string;challenge_json:string;claim_id:string;outcome:string;expires_at_ms:number}
export function reauthorizationSigningBytes(action:"challenge"|"register", native:unknown, publication:unknown,
 delegation:unknown, project?:Readonly<{platform:unknown;build:unknown}>):Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([reauthorizationVersion,"POST",reauthorizationPrefix+action,
  ...(action === "challenge" ? [native,publication,delegation] : [publication,native,delegation]),
  ...(project?[projectWidgetRoleVersion,project.platform,project.build]:[])])));
}
function signatureKey(spki:string) {
 return crypto.subtle.importKey("spki",Uint8Array.from(atob(spki),c=>c.charCodeAt(0)),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
}
function widget(delegation:Enrolment,projectPlatform:unknown) {
 const p=delegation.policy;
 const target=widgetInstallationTarget(p.platform, p.apns_environment);
 need(target&&p.token_role==="widget"&&p.activity_profile===null&&!p.external_content_allowed&&
  p.target.app_bundle_id===target.bundle&&
  p.target.extension_bundle_id===target.extensionBundle&&p.target.widget_kind===target.kind,"native_role_scope_mismatch",403);
 return projectPlatform==="macos"&&p.platform==="macos"&&p.apns_environment==="sandbox"?projectMacWidgetApplePolicy:target.apple;
}
/** Only this principal's genuine saved Apple key and a newer exact publication qualify. */
export function createInstallationReauthorization(env:AppEnv & ProjectReleaseRuntimeConfig,current:()=>boolean) {
 return async(request:Request)=>{
  let window:RequestWindow|undefined, claimed:ChallengeRow|undefined;
  try {
   const path=new URL(request.url).pathname, action=path.slice(reauthorizationPrefix.length);
   need(request.method==="POST"&&(action==="challenge"||action==="register")&&
    request.url==="https://api.djconnect.dev"+reauthorizationPrefix+action&&
    !request.headers.has("origin")&&!request.headers.has("cookie"),"native_role_route_unavailable",404);
   const db=env.DB, selected=installationNativePolicy, authority=projectReleaseAuthority(env);
   const live=()=>current()&&env.DB===db&&projectReleaseAuthority(env)===authority&&!request.signal.aborted;
   const credential=await authenticateInstallation(request,db,live);
   const input=await readFirstKeyBody(request,action==="challenge"?8192:24576,true);
   const projectMode=input!==null&&typeof input==="object"&&
    (Object.hasOwn(input,"project_release_platform")||Object.hasOwn(input,"project_release_build"));
   const extra=projectMode?["project_release_platform","project_release_build"]:[];
   closed(input,action==="challenge"?["contract_version","first_key_receipt","publication_operation_id","delegation","signature",...extra]:
    ["contract_version","challenge","first_key_receipt","delegation","apple_proof",...extra]);
   const project=projectMode?Object.freeze({platform:input.project_release_platform,build:input.project_release_build}):undefined;
   need(input.contract_version===1&&input.first_key_receipt!==null&&typeof input.first_key_receipt==="object"&&!Array.isArray(input.first_key_receipt));
   const native=input.first_key_receipt as Record<string,unknown>, nativeJSON=canonical(native);
   need(native.install_credential_id===credential.id&&native.state==="registered"&&native.key_revision===1,"native_role_first_key_required",403);
   const delegation=enrolment(input.delegation,Date.now(),[]);
   const expectedApple=widget(delegation,project?.platform);
   need(delegation.install_id===native.api_installation_id&&delegation.approval_reference===native.registry_generation,"native_role_scope_mismatch",403);
   let challenge:Record<string,unknown>|undefined;
   if(action==="register") {
    need(input.challenge!==null&&typeof input.challenge==="object"&&!Array.isArray(input.challenge));
    challenge=input.challenge as Record<string,unknown>;
    closed(challenge,["contract_version","api_audience","challenge_id","challenge_nonce","expires_at_ms",
     "publication_operation_id","first_key_receipt_sha256","delegation_sha256"]);
    need(challenge.contract_version===1&&challenge.api_audience==="djc-native-push/1");
   }
   const publication=action==="challenge"?input.publication_operation_id:challenge!.publication_operation_id;
   need(typeof publication==="string"&&/^[A-Za-z0-9_-]{1,128}$/.test(publication));
   let guardSQL=`EXISTS(SELECT 1 FROM native_installation_first_key k
    JOIN install_tokens i ON i.id=k.credential_id AND i.token_hash=? AND i.ha_install_id=? AND i.disabled=0
    JOIN native_installation_pair_publications original ON original.credential_id=k.credential_id AND original.operation_id=k.operation_id
    JOIN native_installation_pair_publications p ON p.credential_id=k.credential_id AND p.operation_id=?
    WHERE k.credential_id=? AND k.operation_id=? AND k.receipt=? AND k.policy_id=? AND k.retired=0
    AND k.apple_key_id_b64 IS NOT NULL AND k.apple_public_key_spki_b64 IS NOT NULL AND k.apple_assertion_policy_json IS NOT NULL
    AND typeof(k.apple_counter)='integer' AND k.apple_counter>=0 AND k.apple_counter<=4294967295
    AND k.apple_evidence_expires_at_ms>${sqlNow} AND k.apple_status_expires_at_ms>${sqlNow}
    AND p.request_expires_at_ms>${sqlNow} AND p.operation_id<>original.operation_id
    AND p.consent_revision>=original.consent_revision
    AND (p.consent_revision>original.consent_revision OR EXISTS (
      SELECT 1 FROM native_installation_surface_bindings prior
      WHERE prior.credential_id=k.credential_id AND prior.credential_hash=i.token_hash
      AND prior.ha_install_id=i.ha_install_id AND prior.native_operation_id=k.operation_id
      AND prior.native_receipt_json=k.receipt AND prior.pair_binding=p.pair_binding
      AND prior.consent_revision=p.consent_revision))
    AND json_extract(k.original_request,'$.pairing_generation')=p.pairing_generation
    AND json_extract(k.original_request,'$.pair_binding')=p.pair_binding
    AND json_extract(k.original_request,'$.owner_binding')=p.owner_binding
    AND json_extract(k.original_request,'$.device_binding')=p.device_binding
    AND json_extract(k.original_request,'$.core_key_thumbprint')=p.core_key_thumbprint
    AND NOT EXISTS(SELECT 1 FROM native_installation_key_retirements r WHERE r.credential_id=k.credential_id AND r.pair_binding=p.pair_binding)
    AND NOT EXISTS(SELECT 1 FROM native_installation_consent_withdrawals w WHERE w.credential_id=k.credential_id
     AND w.pair_binding=p.pair_binding AND w.through_revision>=p.consent_revision))`;
   const guardValues=[credential.token_hash,credential.ha_install_id,publication,credential.id,native.operation_id,nativeJSON,selected.id];
   const key=await db.prepare(`SELECT k.*,p.request_expires_at_ms,p.consent_revision FROM native_installation_first_key k
    JOIN native_installation_pair_publications p ON p.credential_id=k.credential_id AND p.operation_id=?
    WHERE k.credential_id=? AND k.operation_id=? AND ${guardSQL}`)
    .bind(publication,credential.id,native.operation_id,...guardValues).first<NativeKey>();
   need(key&&live(),"native_role_current_publication_required",403);
   need(Number.isSafeInteger(key.apple_counter)&&key.apple_counter>=0&&key.apple_counter<=0xffffffff,
    "native_role_saved_counter_invalid",503);
   // Capture the genuine stored key metadata before any further await. Its
   // original identity/deadlines must still match at every SQL commit; a later
   // assertion counter is separately serialized by the actual counter CAS.
   guardSQL += ` AND EXISTS(SELECT 1 FROM native_installation_first_key WHERE credential_id=? AND operation_id=?
    AND key_spki=? AND apple_key_id_b64=? AND apple_public_key_spki_b64=? AND apple_assertion_policy_json=?
    AND apple_evidence_expires_at_ms=? AND apple_status_expires_at_ms=?)`;
   guardValues.push(credential.id,native.operation_id,key.key_spki,key.apple_key_id_b64,key.apple_public_key_spki_b64,
    key.apple_assertion_policy_json,key.apple_evidence_expires_at_ms,key.apple_status_expires_at_ms);
   const policy=JSON.parse(key.apple_assertion_policy_json) as Record<string,unknown>;
   const projectMac=project?.platform==="macos";
   need(projectMac===Object.hasOwn(policy,"verified_app_attest_environment"),
    "native_role_saved_apple_policy_required",403);
   const measuredMac=Object.hasOwn(policy,"mac_cdhash_sha256");
   need(!measuredMac||(projectMac&&typeof policy.mac_cdhash_sha256==="string"&&/^[a-f0-9]{64}$/.test(policy.mac_cdhash_sha256)),
    "native_role_saved_apple_policy_required",403);
   closed(policy,["profile","app_identifier","bundle_version","launch_validation_category_b64",
    ...(projectMac?["verified_app_attest_environment"]:[]),...(measuredMac?["mac_cdhash_sha256"]:[])]);
   need(!projectMac||policy.verified_app_attest_environment==="production","native_role_saved_apple_policy_required",403);
   need(policy.profile==="host_wake_apple_assertion_properties_v2"&&policy.app_identifier===expectedApple.app_identifier&&
    typeof policy.bundle_version === "string" &&
    isAppleBuildAtLeast(policy.bundle_version, expectedApple.minimum_bundle_version) &&
    policy.launch_validation_category_b64===expectedApple.launch_validation_category_b64,
    "native_role_saved_apple_policy_required",403);
   const publicKey=await signatureKey(key.key_spki);
   const exported=await crypto.subtle.exportKey("jwk",await crypto.subtle.importKey("spki",
    Uint8Array.from(atob(key.key_spki),c=>c.charCodeAt(0)),{name:"ECDSA",namedCurve:"P-256"},true,["verify"])) as JsonWebKey;
   need(exported.x===delegation.public_key.x&&exported.y===delegation.public_key.y,"native_role_key_mismatch",403);
   const qualified=project?await selectProjectWidgetReauthorization(db,authority??null,credential.id,String(native.operation_id),
    project.platform,project.build,delegation,request.signal):undefined;
   if(qualified){
    // Reusing a build requires the original measurement. A successor must
    // prove its own independently released measurement in its signed assertion.
    need(!measuredMac||(qualified.old.macCDHashSha256!==undefined&&qualified.next.macCDHashSha256!==undefined&&
     (qualified.old.signedBuild!==policy.bundle_version||qualified.old.macCDHashSha256===policy.mac_cdhash_sha256)&&
     (qualified.next.signedBuild!==policy.bundle_version||qualified.next.macCDHashSha256===policy.mac_cdhash_sha256)),
     "native_role_saved_apple_policy_required",403);
    guardSQL += ` AND (${qualified.sql})`;
    guardValues.push(...qualified.values);
   } else if(await db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='native_installation_project_widget_roles'").first()){
    // A project-linked key may never fall through to the unchanged v1 path.
    guardSQL += ` AND NOT EXISTS(SELECT 1 FROM native_installation_project_widget_roles b
      WHERE b.credential_id=? AND b.native_operation_id=?)`;
    guardValues.push(credential.id,native.operation_id);
    need(!await db.prepare(`SELECT 1 FROM native_installation_project_widget_roles WHERE credential_id=? AND native_operation_id=?`)
      .bind(credential.id,native.operation_id).first(),"native_project_widget_reauthorization_unavailable",403);
   }
   const original={contract_version:1,first_key_receipt:native,publication_operation_id:publication,delegation,
    ...(qualified?{project_release_claim:qualified.claimJSON}:{})};
   const originalJSON=canonical(original);
   const deadline=Math.min(key.request_expires_at_ms,key.apple_evidence_expires_at_ms,key.apple_status_expires_at_ms,
    qualified?.next.expiresAtMs??Infinity);
   need(Date.now()<deadline&&delegation.policy.original_grant_expires_at_ms<=Math.min(key.apple_evidence_expires_at_ms,
    key.apple_status_expires_at_ms),"native_role_evidence_expired",403);
   if(action==="challenge") {
    need(await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},publicKey,bytes(input.signature as string,64),
     reauthorizationSigningBytes("challenge",native,publication,delegation,project))&&live(),"native_role_signature_required",403);
    const id=crypto.randomUUID(),claim=crypto.randomUUID(),nonce=base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
    const challenge={contract_version:1,api_audience:"djc-native-push/1",challenge_id:id,challenge_nonce:nonce,
     expires_at_ms:Math.min(Date.now()+120000,deadline),publication_operation_id:publication,
     first_key_receipt_sha256:await sha256Hex(nativeJSON),delegation_sha256:await sha256Hex(canonical(delegation))};
    const saved=await db.prepare(`INSERT OR IGNORE INTO native_installation_role_challenges
     (id,credential_id,credential_hash,ha_install_id,native_operation_id,native_receipt_json,publication_operation_id,
      consent_revision,request_json,challenge_json,expires_at_ms,claim_id,outcome${qualified?",project_claim_json":""})
     SELECT ?,?,?,?,?,?,?,?,?,?,?,?,'pending'${qualified?",?":""} WHERE ${guardSQL}
     AND NOT EXISTS(SELECT 1 FROM surface_push_delegations WHERE id=?) RETURNING id`)
     .bind(id,credential.id,credential.token_hash,credential.ha_install_id,native.operation_id,nativeJSON,publication,key.consent_revision,
      originalJSON,canonical(challenge),challenge.expires_at_ms,claim,...(qualified?[qualified.claimJSON]:[]),...guardValues,delegation.delegation_id).first();
    need(saved&&live(),"native_role_challenge_consumed",409);
    return Response.json(challenge,{headers});
   }
   closed(input.apple_proof,["kind","key_id_b64","proof_b64"]);
   const proof=input.apple_proof as Record<string,unknown>;
   need(proof.kind==="assertion"&&proof.key_id_b64===key.apple_key_id_b64&&typeof proof.proof_b64==="string"&&
    proof.proof_b64.length>0&&proof.proof_b64.length<=12288&&/^[A-Za-z0-9+/]+={0,2}$/.test(proof.proof_b64)&&
    btoa(atob(proof.proof_b64))===proof.proof_b64,"native_role_assertion_required",403);
   const claim=crypto.randomUUID();
   claimed=await db.prepare(`UPDATE native_installation_role_challenges SET outcome='verifying',claim_id=?
    WHERE id=? AND credential_id=? AND credential_hash=? AND ha_install_id=? AND native_operation_id=? AND native_receipt_json=?
     AND publication_operation_id=? AND consent_revision=? AND request_json=? AND challenge_json=? AND outcome='pending'
     AND expires_at_ms>${sqlNow} ${qualified?"AND project_claim_json=?":""} AND ${guardSQL} RETURNING *`)
    .bind(claim,challenge!.challenge_id,credential.id,credential.token_hash,credential.ha_install_id,native.operation_id,nativeJSON,
     publication,key.consent_revision,originalJSON,canonical(challenge),...(qualified?[qualified.claimJSON]:[]),...guardValues).first<ChallengeRow>()??undefined;
   need(claimed&&live(),"native_role_challenge_consumed",409);
   const remaining=claimed.expires_at_ms-Date.now();need(remaining>0,"native_role_challenge_consumed",409);
   window=new RequestWindow(Date.now,AbortSignal.any([request.signal,AbortSignal.timeout(remaining)]));
   const counter=await verifyNativeAssertionCrypto(Uint8Array.from(atob(proof.proof_b64),c=>c.charCodeAt(0)),
    reauthorizationSigningBytes("register",native,challenge,delegation,project),
    {public_key_spki_b64:key.apple_public_key_spki_b64,native_key_id_b64:key.apple_key_id_b64,counter:key.apple_counter},
    {profile:"host_wake_apple_assertion_properties_v2",app_identifier:expectedApple.app_identifier,
     ...(qualified?{bundle_version:qualified.next.signedBuild}:{minimum_bundle_version:policy.bundle_version}),
     ...(measuredMac?{mac_cdhash_sha256:qualified!.next.macCDHashSha256}:{}),
     launch_validation_category_b64:expectedApple.launch_validation_category_b64},window);
   need(counter!==null&&live(),"native_role_assertion_rejected",403);window.check();
   const keyHash=await thumbprint(delegation.public_key),requestHash=await sha256Hex(new TextDecoder().decode(
    reauthorizationSigningBytes("challenge",native,publication,delegation,project)));
   const scope=await sha256Hex(canonical([ISSUER_VERSION,"delegation",delegation.delegation_id,1,delegation.install_id,
    delegation.device_binding,delegation.owner_binding,delegation.grant_binding,delegation.source_binding,delegation.binding_id,keyHash,delegation.policy]));
   const originalPair=(JSON.parse(key.original_request) as {pair_binding:string}).pair_binding;
   const claimGuard=`EXISTS(SELECT 1 FROM native_installation_role_challenges WHERE id=? AND claim_id=? AND outcome='verifying'
    AND expires_at_ms>${sqlNow} AND request_json=?)`;
   const claimValues=[claimed.id,claim,originalJSON];
   const roleGuard=`${guardSQL} AND ${claimGuard} AND EXISTS(SELECT 1 FROM native_installation_first_key WHERE credential_id=?
    AND operation_id=? AND apple_counter=? AND apple_counter_claim=? AND apple_key_id_b64=? AND apple_public_key_spki_b64=?
    AND apple_assertion_policy_json=?)`;
   const roleValues=[...guardValues,...claimValues,credential.id,native.operation_id,counter,claim,
    key.apple_key_id_b64,key.apple_public_key_spki_b64,key.apple_assertion_policy_json];
   const exactSuccessor=`EXISTS(SELECT 1 FROM surface_push_delegations WHERE id=? AND enrol_operation_id=? AND scope_digest=?
      AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM native_installation_surface_bindings n WHERE n.delegation_id=surface_push_delegations.id
       AND n.credential_id=? AND n.native_operation_id=? AND n.publication_operation_id=? AND n.scope_digest=surface_push_delegations.scope_digest))`;
   const successorValues=[delegation.delegation_id,delegation.operation_id,scope,credential.id,native.operation_id,publication];
   const ack={contract_version:1,success:true,state:"enrolled",replayed:false,delegation_id:delegation.delegation_id,
    delegation_revision:1,key_thumbprint:keyHash,scope_digest:scope,expires_at_ms:delegation.policy.original_grant_expires_at_ms,
    enrol_operation_id:delegation.operation_id,install_credential_id:credential.id,native_operation_id:native.operation_id,
    native_api_installation_id:native.api_installation_id,native_registry_generation:native.registry_generation,
    enrolment_sha256:requestHash,publication_operation_id:publication,reauthorization_challenge_id:claimed.id};
   const rotation=qualified?[
    db.prepare(`INSERT INTO native_project_widget_rotation_commits
     (delegation_id,prior_delegation_id,credential_id,native_operation_id,authority,descriptor_digest,signed_build,generation,apple_counter,apple_counter_claim,committed)
     SELECT ?,?,?,?,?,?,?,?,?,?,1 WHERE ${roleGuard} AND ${exactSuccessor}`)
     .bind(delegation.delegation_id,qualified.prior.delegation_id,credential.id,native.operation_id,qualified.next.authority,
      qualified.next.descriptorDigest,qualified.next.signedBuild,qualified.prior.generation+1,counter,claim,...roleValues,...successorValues),
    db.prepare(`UPDATE native_installation_project_widget_roles SET delegation_id=?,enrol_operation_id=?,scope_digest=?,descriptor_digest=?,signed_build=?,generation=generation+1
      WHERE credential_id=? AND native_operation_id=? AND delegation_id=? AND descriptor_digest=? AND authority=? AND generation=? AND ${roleGuard}
       AND EXISTS(SELECT 1 FROM native_project_widget_rotation_commits WHERE delegation_id=? AND apple_counter_claim=?)`)
     .bind(delegation.delegation_id,delegation.operation_id,scope,qualified.next.descriptorDigest,qualified.next.signedBuild,
      credential.id,native.operation_id,qualified.prior.delegation_id,qualified.prior.descriptor_digest,qualified.next.authority,qualified.prior.generation,
      ...roleValues,delegation.delegation_id,claim),
    db.prepare(`UPDATE surface_push_delegations SET revoked_at=${sqlNow} WHERE id=? AND revoked_at IS NULL
      AND EXISTS(SELECT 1 FROM native_installation_live_delegations WHERE id=? AND scope_digest=? AND enrol_operation_id=?)`)
     .bind(qualified.prior.delegation_id,delegation.delegation_id,scope,delegation.operation_id),
    // The migration's finalizer raises ABORT if any step missed the CAS,
    // the successor isn't live, or the old generation wasn't scrubbed/revoked.
    db.prepare(`UPDATE native_installation_role_challenges SET outcome='enrolled',ack_json=? WHERE id=? AND claim_id=? AND outcome='verifying'`)
     .bind(canonical(ack),claimed.id,claim),
   ]:[];
   await window.run(()=>db.batch([
    db.prepare(`UPDATE native_installation_first_key SET apple_counter=?,apple_counter_claim=?
     WHERE credential_id=? AND operation_id=? AND typeof(apple_counter)='integer' AND apple_counter=? AND apple_key_id_b64=? AND apple_public_key_spki_b64=?
      AND apple_assertion_policy_json=? AND ${guardSQL} AND ${claimGuard}`)
     .bind(counter,claim,credential.id,native.operation_id,key.apple_counter,key.apple_key_id_b64,key.apple_public_key_spki_b64,
      key.apple_assertion_policy_json,...guardValues,...claimValues),
    db.prepare(`INSERT OR IGNORE INTO surface_push_delegations
     (id,revision,enrol_operation_id,approval_reference,install_id,device_binding,owner_binding,grant_binding,source_binding,
      binding_id,public_key_json,key_thumbprint,policy_json,scope_digest,expires_at,created_at,revoked_at)
     SELECT ?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL WHERE ${roleGuard}`)
     .bind(delegation.delegation_id,delegation.operation_id,delegation.approval_reference,delegation.install_id,
      delegation.device_binding,delegation.owner_binding,delegation.grant_binding,delegation.source_binding,delegation.binding_id,
      canonical(delegation.public_key),keyHash,canonical(delegation.policy),scope,delegation.policy.original_grant_expires_at_ms,
      Date.now(),...roleValues),
    db.prepare(`INSERT OR IGNORE INTO native_installation_surface_bindings
     (delegation_id,credential_id,credential_hash,ha_install_id,native_operation_id,publication_operation_id,native_receipt_json,
      pair_binding,consent_revision,enrolment_sha256,scope_digest,admission_kind)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,'reauthorization' WHERE ${roleGuard}
     AND EXISTS(SELECT 1 FROM surface_push_delegations WHERE id=? AND enrol_operation_id=? AND scope_digest=? AND revoked_at IS NULL)`)
     .bind(delegation.delegation_id,credential.id,credential.token_hash,credential.ha_install_id,native.operation_id,publication,
      nativeJSON,originalPair,key.consent_revision,requestHash,scope,...roleValues,delegation.delegation_id,delegation.operation_id,scope),
    ...rotation,
    ...(!qualified?[db.prepare(`UPDATE native_installation_role_challenges SET outcome='enrolled',ack_json=? WHERE id=? AND claim_id=?
     AND outcome='verifying' AND ${roleGuard} AND EXISTS(SELECT 1 FROM native_installation_live_delegations WHERE id=?
      AND scope_digest=? AND enrol_operation_id=?)`)
     .bind(canonical(ack),claimed!.id,claim,...roleValues,delegation.delegation_id,scope,delegation.operation_id)]:[]),
   ]));
   const winner=await window.run(()=>db.prepare(`SELECT 1 FROM native_installation_role_challenges c
    JOIN native_installation_live_delegations d ON d.id=? WHERE c.id=? AND c.claim_id=? AND c.outcome='enrolled' AND c.ack_json=?`)
    .bind(delegation.delegation_id,claimed!.id,claim,canonical(ack)).first());
   need(winner&&live(),"native_role_reauthorization_unknown",409);
   return Response.json(ack,{headers});
  }catch(error){
   if(claimed) await env.DB.prepare("UPDATE native_installation_role_challenges SET outcome='unknown' WHERE id=? AND claim_id=? AND outcome='verifying'")
    .bind(claimed.id,claimed.claim_id).run();
   return Response.json({contract_version:1,success:false,error:error instanceof SurfaceError?error.code:"native_role_unavailable"},
    {status:error instanceof SurfaceError?error.status:503,headers});
  }finally{window?.close();}
 };
}

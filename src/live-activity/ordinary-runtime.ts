import {projectMobileActivityRowsSQL, projectReleaseAuthority} from "../native-push/project-release-runtime";
import {readProjectMobileActivityDistribution} from "../native-push/project-release-catalog";
import {base64Decode,base64Encode} from "../crypto";
import {authenticateInstallation} from "../native-push/installation-publisher";
import {pairedMobileReleaseEligibilitySQL,selectOrdinarySignedDistribution} from "../host-wake-receiving/ordinary-distribution";
import {openRealmProvider} from "../surface-push/realm-provider";
import {need} from "../surface-push/wire";
import type {ApnsEnvironment,AppEnv} from "../types";
import {RequestWindow} from "../../coordinator/host-app-wake-receiving/request-window";
import {ACTIVITY_APNS_TOPIC,ACTIVITY_END_PATH,createOrdinaryActivityEndHttp,type ActivityProvider} from "./ordinary-end";
import {ACTIVITY_ROLE,ACTIVITY_TARGET_PREFIX} from "./ordinary-target-wire";
import {createOrdinaryActivityTargetHttp} from "./ordinary-target";
import {ACTIVITY_PLAYBACK_UPDATE_PATH,ACTIVITY_UPDATE_PATH,createOrdinaryActivityUpdateHttp} from "./ordinary-update";

interface OrdinaryActivityEnvironment extends AppEnv {
 readonly PROJECT_RELEASE_CATALOG_AUTHORITY?:string;
 readonly NATIVE_PAIRED_TRANSPORT_ENABLED?:string;
 readonly ORDINARY_ACTIVITYKIT_ENABLED?:string;
 readonly ORDINARY_ACTIVITYKIT_TOKEN_ENCRYPTION_KEY?:string;
 readonly ORDINARY_ACTIVITYKIT_SANDBOX_APNS_KEY_ID?:string;
 readonly ORDINARY_ACTIVITYKIT_SANDBOX_APNS_PRIVATE_KEY?:string;
 readonly ORDINARY_ACTIVITYKIT_PRODUCTION_APNS_KEY_ID?:string;
 readonly ORDINARY_ACTIVITYKIT_PRODUCTION_APNS_PRIVATE_KEY?:string;
}

const prefix="/v1/push/live-activity/ordinary";
export const ACTIVITY_READINESS_PATH=prefix+"/readiness";
const origin="https://api.djconnect.dev";
const team="ZEML4LPXH4";
const bundle="dev.djconnect.ios";
const headers={"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const runtimeBindings=[
 "DB","NATIVE_PAIRED_TRANSPORT_ENABLED","ORDINARY_ACTIVITYKIT_ENABLED","ORDINARY_ACTIVITYKIT_TOKEN_ENCRYPTION_KEY",
 "PROJECT_RELEASE_CATALOG_AUTHORITY",
 "ORDINARY_ACTIVITYKIT_SANDBOX_APNS_KEY_ID","ORDINARY_ACTIVITYKIT_SANDBOX_APNS_PRIVATE_KEY",
 "ORDINARY_ACTIVITYKIT_PRODUCTION_APNS_KEY_ID","ORDINARY_ACTIVITYKIT_PRODUCTION_APNS_PRIVATE_KEY",
] as const;
const unavailable=()=>Response.json({error:"live_activity_runtime_unavailable"},{status:503,headers});

function selectedProvider(environment:ApnsEnvironment,keyID:string|undefined,privateKey:string|undefined):ActivityProvider|undefined {
 if (!keyID || !privateKey) return undefined;
 return Object.freeze({environment,topic:ACTIVITY_APNS_TOPIC,APNS_TEAM_ID:team,APNS_KEY_ID:keyID,APNS_PRIVATE_KEY:privateKey});
}

/** Default-off runtime selection. The hosted release catalog is the current
 * build authority. A dedicated provider slot is selected for each Apple realm. */
export function dispatchOrdinaryActivityKitRequest(request:Request,environment:unknown):Promise<Response>|undefined {
 const location=new URL(request.url);
 const path=location.pathname;
 if (path!==prefix && !path.startsWith(prefix+"/")) return undefined;
 return (async()=>{
  const env=environment as OrdinaryActivityEnvironment;
  const snapshot=Object.freeze(Object.fromEntries(runtimeBindings.map(name=>[name,env[name]]))) as Pick<OrdinaryActivityEnvironment,typeof runtimeBindings[number]>;
  const current=()=>snapshot.NATIVE_PAIRED_TRANSPORT_ENABLED==="1" && snapshot.ORDINARY_ACTIVITYKIT_ENABLED==="1" &&
   runtimeBindings.every(name=>env[name]===snapshot[name]);
  if (!current()) return unavailable();
  try {
   const db=snapshot.DB;
   const authority=projectReleaseAuthority(snapshot);
   const providers=Object.freeze({
    sandbox:selectedProvider("sandbox",snapshot.ORDINARY_ACTIVITYKIT_SANDBOX_APNS_KEY_ID,snapshot.ORDINARY_ACTIVITYKIT_SANDBOX_APNS_PRIVATE_KEY),
    production:selectedProvider("production",snapshot.ORDINARY_ACTIVITYKIT_PRODUCTION_APNS_KEY_ID,snapshot.ORDINARY_ACTIVITYKIT_PRODUCTION_APNS_PRIVATE_KEY),
   });
   const encryptionKey=()=>{
    const source=snapshot.ORDINARY_ACTIVITYKIT_TOKEN_ENCRYPTION_KEY;
    need(typeof source==="string" && current());
    const raw=base64Decode(source);
    try {need(raw.byteLength===32 && base64Encode(raw)===source);}
    finally {raw.fill(0);}
    return source;
   };
   const admitRealm=async(platform:"ios"|"ipados",realm:ApnsEnvironment,window:RequestWindow)=>{
    need(!window.signal.aborted && current());
    encryptionKey();
    const configuration=providers[realm];
    need(configuration);
    const family=platform==="ios"?"ios":"ipados";
    const candidate=await window.run(()=>db.prepare(`SELECT build FROM ordinary_host_wake_distributions
     WHERE bundle_id=? AND team_id=? AND apns_environment=? AND ${family}=1 AND retired=0
     ORDER BY length(run_id) DESC, run_id DESC LIMIT 1`).bind(bundle,team,realm).first<{build:string}>());
    need(current());
    if (candidate) {
     await window.run(()=>selectOrdinarySignedDistribution(db,{original:{platform,apns_environment:realm},
      assertedBundleVersion:candidate.build,expiresAt:window.expiresAt}));
    } else {
     need(realm==="sandbox" && authority);
     const project=await window.run(()=>db.prepare(`SELECT build FROM (${projectMobileActivityRowsSQL(authority)})
      WHERE project_platform=? ORDER BY length(build) DESC, build DESC LIMIT 1`).bind(platform).first<{build:string}>());
     need(project);
     await window.run(()=>readProjectMobileActivityDistribution(db,platform,project.build,authority,
      window.expiresAt,window.signal));
    }
    const provider=openRealmProvider(realm, configuration, () => window.check());
    try {await window.run(()=>provider.authorizeProvider());}
    finally {provider.close();}
    need(current());
   };
   if (path===ACTIVITY_READINESS_PATH) {
    const platform=location.searchParams.get("platform"), realm=location.searchParams.get("apns_environment");
    const transport=location.searchParams.get("transport_operation_id");
    need(request.method==="GET" && location.origin===origin && request.body===null &&
     !request.headers.has("origin") && !request.headers.has("cookie") && (platform==="ios" || platform==="ipados") &&
     (realm==="sandbox" || realm==="production") && typeof transport==="string" && /^[A-Za-z0-9_-]{1,128}$/.test(transport) &&
     request.url===origin+ACTIVITY_READINESS_PATH+`?platform=${platform}&apns_environment=${realm}&transport_operation_id=${transport}`);
    const window=new RequestWindow(Date.now,request.signal);
    try {
     const credential=await authenticateInstallation(request,db,()=>current() && !window.signal.aborted);
     const ownPair=()=>window.run(()=>db.prepare(`SELECT 1 FROM native_paired_transport_originals p
      JOIN install_tokens t ON t.id=p.credential_id AND t.token_hash=p.credential_hash AND t.ha_install_id=p.ha_install_id
      WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.operation_id=? AND p.retired=0 AND t.disabled=0
      AND p.evidence_expires_at_ms>CAST(unixepoch('subsec')*1000 AS INTEGER) AND p.distribution_receipt_sha256 IS NOT NULL
      AND json_extract(p.receipt_json,'$.version')=1 AND json_extract(p.receipt_json,'$.state')='registered'
      AND json_extract(p.receipt_json,'$.audience')='djconnect-installation-paired-transport'
      AND json_extract(p.receipt_json,'$.install_credential_id')=p.credential_id
      AND json_extract(p.receipt_json,'$.ha_install_id')=p.ha_install_id AND json_extract(p.receipt_json,'$.operation_id')=p.operation_id
      AND json_extract(p.receipt_json,'$.pairing_generation')=p.pairing_generation
      AND json_extract(p.receipt_json,'$.evidence_expires_at_ms')=p.evidence_expires_at_ms
      AND json_extract(p.receipt_json,'$.client_type')='ios' AND json_extract(p.receipt_json,'$.apns_environment')=?
      AND ${pairedMobileReleaseEligibilitySQL(authority)}`)
      .bind(credential.id,credential.token_hash,credential.ha_install_id,transport,realm).first());
     need(await ownPair());
     await admitRealm(platform,realm,window);
     // A read against the expected columns also closes readiness on a Worker
     // whose D1 deployment has not applied the ActivityKit migration.
     await window.run(()=>db.prepare(`SELECT a.registration_operation_id,r.role_core_key_thumbprint,
      p.challenge_json,w.consent_generation,e.provider_status,u.revision
      FROM ordinary_activity_targets a LEFT JOIN ordinary_activity_roles r ON 0
      LEFT JOIN ordinary_activity_target_attempts p ON 0 LEFT JOIN ordinary_activity_consent_withdrawals w ON 0
      LEFT JOIN ordinary_activity_end_attempts e ON 0 LEFT JOIN ordinary_activity_update_attempts u ON 0 LIMIT 0`).all());
     need(await ownPair() && current());
     const body={version:1,ready:true,installation_id:credential.ha_install_id,platform,apns_environment:realm,
      token_role:ACTIVITY_ROLE,terminal_end_only:true};
     need(new TextEncoder().encode(JSON.stringify(body)).length<=512);
     return Response.json(body,{headers});
    } finally {window.close();}
   }
   if (path.startsWith(ACTIVITY_TARGET_PREFIX)) {
    return await createOrdinaryActivityTargetHttp(db,encryptionKey,current,admitRealm,Date.now,authority)(request) ?? unavailable();
   }
   if (path===ACTIVITY_UPDATE_PATH || path===ACTIVITY_UPDATE_PATH+"/challenge" ||
       path===ACTIVITY_PLAYBACK_UPDATE_PATH || path===ACTIVITY_PLAYBACK_UPDATE_PATH+"/challenge") {
    return await createOrdinaryActivityUpdateHttp(db,providers,encryptionKey,current,fetch,Date.now,snapshot.PROJECT_RELEASE_CATALOG_AUTHORITY)(request) ?? unavailable();
   }
   if (path===ACTIVITY_END_PATH || path.startsWith(ACTIVITY_END_PATH+"/")) {
    return await createOrdinaryActivityEndHttp(db,providers,encryptionKey,current,fetch,Date.now,authority)(request) ?? unavailable();
   }
   return unavailable();
  } catch {return unavailable();}
 })();
}

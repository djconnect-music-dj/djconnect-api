import {isInvalidTokenReason,readApnsRejectionReason} from "../apns";
import {rejectRedirect} from "../fetch-redirect";
import {base64Url,sha256Hex} from "../crypto";
import {authenticateInstallation} from "../native-push/installation-publisher";
import {readProjectPrivateActivityPlayback} from "../native-push/project-release-catalog";
import {readFirstKeyBody} from "../native-push/first-key-service";
import {ACTIVITY_PLAYBACK_SCOPE,ACTIVITY_UPDATE_SCOPE,type ActivityUpdateScope} from "../host-wake-receiving/ordinary-distribution";
import {unseal} from "../surface-push/crypto";
import {closed,hex,id} from "../surface-push/issuer-wire";
import {openRealmProvider} from "../surface-push/realm-provider";
import {createSurfaceProvider} from "../surface-push/provider";
import {encodeRichActivityUpdate,RICH_ACTIVITY_PROFILE} from "../surface-push/rich-activity-fragments";
import {canonical,need} from "../surface-push/wire";
import {RequestWindow} from "../../coordinator/host-app-wake-receiving/request-window";
import {ACTIVITY_APNS_TOPIC,attemptScope,clocks,headers,origin,parseActivityID,prove,retained,selectActivityDistribution,scope,sqlNow,targetScope,uuid,
 type ActivityProvider,type Attempt,type Realm,type Target} from "./ordinary-dispatch-support";
import {activityTargetTokenAAD} from "./ordinary-target";
import {isPrivateActivityPresentationUUID,type ActivityTargetOriginal} from "./ordinary-target-wire";

export const ACTIVITY_UPDATE_PATH="/v1/push/live-activity/ordinary/update";
export const ACTIVITY_PLAYBACK_UPDATE_PATH="/v1/push/live-activity/ordinary/playback-update";
const targetGrant=(update:ActivityUpdateScope,authority?:string)=>retained(authority)+` AND json_extract(a.original_json,'$.update_scope')='${update}'
 AND json_extract(d.receipt_json,'$.${update===ACTIVITY_PLAYBACK_SCOPE ? 'activitykit_playback_update_scope' : 'activitykit_update_scope'}')='${update}'`;
const noTerminal=`NOT EXISTS(SELECT 1 FROM ordinary_activity_end_attempts WHERE ${targetScope} AND state<>'pending')`;
const updateScope=targetScope+" AND consent_generation=?";
const maxPendingUpdates=4;
const newer=`NOT EXISTS(SELECT 1 FROM ordinary_activity_update_attempts WHERE ${updateScope} AND state<>'pending'
 AND (revision>=? OR source_timestamp>=? OR (state='dispatch_started' AND deadline_ms>${sqlNow})))`;

export function activityUpdateSigningBytes(challenge:unknown,request:unknown):Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-ORDINARY-ACTIVITY-UPDATE-V1","POST",ACTIVITY_UPDATE_PATH,challenge,request,
 ])));
}

export function activityPlaybackSigningBytes(challenge:unknown,request:unknown):Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-ORDINARY-ACTIVITY-PLAYBACK-UPDATE-V1","POST",ACTIVITY_PLAYBACK_UPDATE_PATH,challenge,request,
 ])));
}

export function validatedPrivatePlayback(value:unknown) {
 const hasMood=value!==null && typeof value==="object" && Object.hasOwn(value,"mood");
 closed(value,["item_id","title","artist","position_ms","duration_ms","is_playing",...(hasMood?["mood"]:[])]);
 const mood=value.mood;
 need(!hasMood || mood==="chill" || mood==="groove" || mood==="energy" || mood==="party");
 const encoder=new TextEncoder();
 const text=(v:unknown):v is string=>typeof v==="string" && v.length>0 && v.trim()===v &&
  encoder.encode(v).length<=256 && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(v);
 const position=value.position_ms, duration=value.duration_ms;
 need(typeof value.item_id==="string" && /^[a-f0-9]{24}$/.test(value.item_id) &&
  text(value.title) && text(value.artist) && typeof position==="number" && Number.isSafeInteger(position) &&
  typeof duration==="number" && Number.isSafeInteger(duration) && 0<=position && position<=duration &&
  duration>0 && duration<=86_400_000 && typeof value.is_playing==="boolean");
 return Object.freeze({item_id:value.item_id,title:value.title,artist:value.artist,
  position_ms:position,duration_ms:duration,is_playing:value.is_playing,...(hasMood?{mood}:{})});
}

// Earlier signed clients require exactly six playback fields. Never infer
// decoder support from a client-supplied build or the requested colour.
export function playbackForBuild(playback:ReturnType<typeof validatedPrivatePlayback>,build:string) {
 if (/^[1-9][0-9]{4,8}$/.test(build) && Number(build)>=40629) return playback;
 const {mood:_,...legacy}=playback;
 return legacy;
}

function privatePlaybackBody(original:ActivityTargetOriginal,sourceTimestamp:number,playback:ReturnType<typeof validatedPrivatePlayback>,
 revision:number,observed:number,expires:number,at:number,build:string):string {
 need(at>=observed && Math.floor(expires/1000)>Math.floor(at/1000));
 const state={schema:"djc_activity_playback/1",presentation_id:original.presentation_id,
  presentation_generation:original.presentation_generation,revision,source_observed_at_ms:observed,
  source_expires_at_ms:expires,playback,
  // Fixed Apple decoders reuse this exact APNs ordering time for artwork-only redraws.
  ...(/^[1-9][0-9]{4,8}$/.test(build) && Number(build)>=40641 ? {activity_update_timestamp:sourceTimestamp} : {})};
 const body=canonical({aps:{timestamp:sourceTimestamp,event:"update",
  "stale-date":Math.floor(expires/1000),"content-state":state}});
 // Reserve substantial headroom for the original signed native attributes.
 need(new TextEncoder().encode(body).length<=3072,"surface_content_too_large",413);
 return body;
}

function neutralBody(attributes:string,observed:number,expires:number,at:number):string {
 const epoch=978_307_200;
 const state=canonical({observedAt:observed/1000-epoch,expiresAt:expires/1000-epoch});
 const bytes=Uint8Array.from(atob(attributes.replaceAll("-","+").replaceAll("_","/")),char=>char.charCodeAt(0));
 const carrier=canonical({schema_version:1,profile_id:RICH_ACTIVITY_PROFILE,attributes_utf8_b64u:attributes,
  content_state_utf8_b64u:base64Url(state),source_observed_at_ms:observed,source_expires_at_ms:expires});
 return encodeRichActivityUpdate(new TextEncoder().encode(carrier),{attributes:bytes,observed,expires},"update",at);
}

/** Exclusive route per signed target. Both modes reuse one atomic claim;
 * the metadata route cannot upgrade an existing neutral or end-only target. */
export function createOrdinaryActivityUpdateHttp(db:D1Database,providers:Readonly<Partial<Record<Realm,ActivityProvider>>>,
 encryptionKey:()=>string,current:()=>boolean,fetcher:typeof fetch=fetch,now=Date.now,projectAuthority?:string) {
 return async (request:Request):Promise<Response|undefined> => {
  const path=new URL(request.url).pathname;
  const privatePlayback=path===ACTIVITY_PLAYBACK_UPDATE_PATH || path===ACTIVITY_PLAYBACK_UPDATE_PATH+"/challenge";
  if (!privatePlayback && path!==ACTIVITY_UPDATE_PATH && path!==ACTIVITY_UPDATE_PATH+"/challenge") return undefined;
  const selectedScope=privatePlayback ? ACTIVITY_PLAYBACK_SCOPE : ACTIVITY_UPDATE_SCOPE;
  const foundGrant=targetGrant(selectedScope,projectAuthority);
  const isChallenge=path.endsWith("/challenge");
  let window:RequestWindow|undefined;
  let claimed:{attempt:string[];claimID:string}|undefined;
  try {
   need(request.method==="POST" && request.url===origin+path && !request.headers.has("origin") && !request.headers.has("cookie"));
   const w=new RequestWindow(now,request.signal); window=w;
   const live=()=>current()&&!w.signal.aborted;
   const credential=await authenticateInstallation(request,db,live);
   const input=await w.run(()=>readFirstKeyBody(request,4096,true));
   if (!isChallenge) {
    closed(input,["version","request","challenge_id","role_core_signature_b64url"]);
    need(input.version===1); uuid(input.challenge_id);
   }
   const value=isChallenge ? input : (input as Record<string,unknown>).request;
   closed(value,["version","event","transport_operation_id","activity_id","registration_operation_id","operation_id",
    "session_binding_sha256","consent_generation","original_authorize_request_sha256","issued_at_ms","expires_at_ms",
    "revision","source_observed_at_ms","source_expires_at_ms",...(privatePlayback ? ["playback"] : [])]);
   need(value.version===1 && value.event===(privatePlayback ? "playback_update" : "update") && live());
   const playback=privatePlayback ? validatedPrivatePlayback(value.playback) : undefined;
   id(value.transport_operation_id); parseActivityID(value.activity_id); uuid(value.registration_operation_id); uuid(value.operation_id);
   hex(value.session_binding_sha256); uuid(value.consent_generation); hex(value.original_authorize_request_sha256);
   const {issued,expires}=clocks(value,w.check());
   const revision=value.revision, observed=value.source_observed_at_ms, sourceExpires=value.source_expires_at_ms;
   need(typeof revision==="number" && Number.isSafeInteger(revision) && revision>0 &&
    typeof observed==="number" && Number.isSafeInteger(observed) && observed>=0 && observed<=issued && observed<=w.check() &&
    typeof sourceExpires==="number" && Number.isSafeInteger(sourceExpires) && observed<sourceExpires &&
    sourceExpires-observed<=120_000 && (!privatePlayback || expires<=sourceExpires) &&
    Math.floor(sourceExpires/1000)>Math.floor(w.check()/1000));
   // Order private updates by their publication time. Keep the original
   // sample and its expiry intact when a newer state uses the same playback.
   const sourceTimestamp=Math.floor((privatePlayback ? issued : observed)/1000);
   const target=[credential.id,value.transport_operation_id,value.activity_id];
   const attempt=[...target,value.operation_id];
   const updateIdentity=[...target,value.consent_generation];
   const identity=[...target,value.registration_operation_id,value.consent_generation,value.session_binding_sha256,
    credential.token_hash,credential.ha_install_id];
   const exact=await w.run(()=>db.prepare(`SELECT a.original_json,a.attributes_utf8_b64u,a.distribution_receipt_sha256,a.expires_at_ms,
    a.token_ciphertext,a.token_nonce,r.role_core_public_key_spki_b64,r.role_core_key_thumbprint,p.evidence_expires_at_ms,
    d.build,d.receipt_json AS distribution_receipt_json ${foundGrant}`)
    .bind(...identity).first<Target & {distribution_receipt_json:string}>());
   need(exact && live() && sourceExpires<=exact.expires_at_ms);
   const original=JSON.parse(exact.original_json) as ActivityTargetOriginal;
   need(!privatePlayback || (isPrivateActivityPresentationUUID(original.presentation_id) &&
    isPrivateActivityPresentationUUID(original.presentation_generation)));
   need(original.activity_id===value.activity_id && original.transport_operation_id===value.transport_operation_id &&
    original.operation_id===value.registration_operation_id && original.original_authorize_request_sha256===value.original_authorize_request_sha256 &&
    original.role_core_key_thumbprint===exact.role_core_key_thumbprint && original.consent_generation===value.consent_generation &&
    original.session_binding_sha256===value.session_binding_sha256 && original.update_scope===selectedScope &&
    observed>=original.issued_at_ms);
   const deadline=Math.min(expires,w.check()+5000,exact.expires_at_ms,exact.evidence_expires_at_ms,sourceExpires);
   const requestJSON=canonical(value), digest=await w.run(()=>sha256Hex(requestJSON));
   // The existing one-shot ledger needs exact identity, not private title/artist.
   const requestPin=privatePlayback ? digest : requestJSON;
   // A selected shared project authority is mandatory for *this* private
   // branch; no alias, downgrade or replacement of the retained target.
   const projectFence=(digest:string|undefined)=>digest===undefined?"":` AND EXISTS(
    SELECT 1 FROM apple_project_push_releases q WHERE q.authority=? AND q.descriptor_digest=? AND q.retired=0 AND q.expires_at>=?
    AND NOT EXISTS(SELECT 1 FROM apple_project_push_release_revoked_authorities x WHERE x.authority=q.authority)
    AND NOT EXISTS(SELECT 1 FROM apple_project_push_releases y WHERE y.authority=q.authority AND y.profile=q.profile
     AND y.platform=q.platform AND y.bundle=q.bundle AND y.build=q.build AND y.retired=0 AND y.expires_at>${sqlNow} AND y.family<>q.family))`;
   const qualifiedProvider=async(expiry:number)=>{
    const release=await w.run(()=>selectActivityDistribution(db,original,exact.build,expiry,w.signal,now,projectAuthority,exact.distribution_receipt_sha256));
    need(release.signedEnvironmentReceiptSha256===exact.distribution_receipt_sha256 &&
     release.canonicalReceiptJSON===exact.distribution_receipt_json &&
     (privatePlayback ? release.activitykitPlaybackUpdateScope : release.activitykitUpdateScope)===selectedScope);
    let projectDigest:string|undefined;
    if(release.project) {
     projectDigest=release.signedEnvironmentReceiptSha256;
    } else if(privatePlayback && projectAuthority!==undefined){
     need(/^[a-f0-9]{64}$/.test(projectAuthority));
     const signed=JSON.parse(release.canonicalReceiptJSON);
     projectDigest=await w.run(()=>readProjectPrivateActivityPlayback(db,{
      platform:original.platform,signedBuild:exact.build,apnsEnvironment:release.environment,
     },projectAuthority,{source:signed.candidate_sha,artifact:release.signedArtifactSha256,
      executable:signed.signed_executable_sha256,deadline:expiry},w.signal,now));
    }
    const selected=providers[release.environment];
    need(selected?.environment===release.environment && selected.topic===ACTIVITY_APNS_TOPIC && selected.APNS_TEAM_ID===release.team);
    const config=Object.freeze({...selected});
    const guard=()=>{
     const at=w.check();
     need(live() && Math.floor(at/1000)<Math.floor(expiry/1000) && at>=issued && providers[release.environment]===selected &&
      Object.entries(config).every(([name,expected])=>selected[name as keyof ActivityProvider]===expected));
     return at;
    };
    guard();
    return {release,config,guard,projectDigest};
   };
   const backpressure=async(projectDigest:string|undefined,includePending:boolean) => {
    const row=await w.run(()=>db.prepare(`SELECT
      MAX(CASE WHEN state<>'pending' THEN revision END) AS seen_revision,
      MAX(CASE WHEN state<>'pending' AND source_timestamp>=? THEN (source_timestamp+1)*1000 END) AS next_source_ms,
      MAX(CASE WHEN state='dispatch_started' AND deadline_ms>${sqlNow} THEN deadline_ms END) AS in_flight_until_ms,
      COUNT(CASE WHEN state='pending' AND deadline_ms>${sqlNow} THEN 1 END) AS pending_count,
      MIN(CASE WHEN state='pending' AND deadline_ms>${sqlNow} THEN deadline_ms END) AS first_pending_deadline_ms
     FROM ordinary_activity_update_attempts WHERE ${updateScope}
      AND EXISTS(SELECT 1 ${foundGrant} AND a.original_json=? AND a.distribution_receipt_sha256=? AND d.receipt_json=?
       ${projectFence(projectDigest)}) AND ${noTerminal}`)
     .bind(sourceTimestamp,...updateIdentity,...identity,exact.original_json,exact.distribution_receipt_sha256,
      exact.distribution_receipt_json,...(projectDigest?[projectAuthority!,projectDigest,deadline]:[]),...target)
     .first<{seen_revision:number|null;next_source_ms:number|null;in_flight_until_ms:number|null;
      pending_count:number;first_pending_deadline_ms:number|null}>());
    need(live());
    const at=w.check();
    if (row?.seen_revision!=null && row.seen_revision>=revision) {
     return Response.json({error:"live_activity_update_superseded"},{status:409,headers});
    }
    const next=Math.max(row?.next_source_ms??0,row?.in_flight_until_ms??0,
     includePending && (row?.pending_count??0)>=maxPendingUpdates ? (row?.first_pending_deadline_ms??0) : 0);
    if (next>0) {
     // This hint is not a grant. A fresh request must qualify the latest state again.
     const delay=Math.max(1,Math.min(5000,next-at));
     return Response.json({error:"live_activity_update_backpressure",retry_after_ms:delay},{status:409,headers});
    }
    return undefined;
   };
   if (isChallenge) {
    // Don't hand out a signing challenge for a target this runtime cannot
    // currently send. Key validation is local; it never contacts APNs or
    // replaces another channel's cached realm signer.
    const {config,guard,projectDigest}=await qualifiedProvider(deadline);
    const probe=createSurfaceProvider(config,guard);
    try {await w.run(()=>probe.authorizeProvider());}
    finally {probe.close();}
    guard();
    const challenge={version:1,challenge_id:crypto.randomUUID(),nonce_b64url:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
     request_sha256:digest,deadline_ms:deadline};
    const [,created]=await w.run(()=>db.batch([
     db.prepare(`DELETE FROM ordinary_activity_update_attempts WHERE ${scope}
      AND (activity_expires_at_ms<=${sqlNow} OR (state='pending' AND deadline_ms<=${sqlNow}))`)
      .bind(credential.id,value.transport_operation_id),
     db.prepare(`INSERT INTO ordinary_activity_update_attempts
      (credential_id,transport_operation_id,activity_id,operation_id,consent_generation,revision,source_timestamp,
       activity_expires_at_ms,request_json,challenge_json,deadline_ms,state)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,'pending'
      WHERE EXISTS(SELECT 1 ${foundGrant} AND a.original_json=? AND a.distribution_receipt_sha256=? AND d.receipt_json=?${projectFence(projectDigest)})
      AND ${noTerminal} AND ${newer} AND ?>${sqlNow}
      AND (SELECT count(*) FROM ordinary_activity_update_attempts WHERE ${updateScope} AND state='pending')<${maxPendingUpdates}
      ON CONFLICT DO NOTHING`)
      .bind(...attempt,value.consent_generation,revision,sourceTimestamp,exact.expires_at_ms,requestPin,canonical(challenge),
       deadline,...identity,exact.original_json,exact.distribution_receipt_sha256,exact.distribution_receipt_json,...(projectDigest?[projectAuthority!,projectDigest,deadline]:[]),...target,...updateIdentity,revision,sourceTimestamp,deadline,...updateIdentity),
    ]));
    if (created.meta.changes!==1) {
     const order=await backpressure(projectDigest,true);
     if (order) return order;
    }
    need(created.meta.changes===1 && live() && w.check()<deadline);
    return Response.json(challenge,{headers});
   }
   closed(input,["version","request","challenge_id","role_core_signature_b64url"]);
   const pending=await w.run(()=>db.prepare(`SELECT request_json,challenge_json,deadline_ms FROM ordinary_activity_update_attempts
    WHERE ${attemptScope} AND state='pending' AND deadline_ms>${sqlNow}`).bind(...attempt).first<Attempt>());
   need(pending?.request_json===requestPin && live() && pending.deadline_ms<=deadline);
   const challenge=JSON.parse(pending.challenge_json);
   need(challenge.challenge_id===input.challenge_id && challenge.request_sha256===digest && challenge.deadline_ms===pending.deadline_ms);
   await prove(exact.role_core_public_key_spki_b64,input.role_core_signature_b64url,(privatePlayback ? activityPlaybackSigningBytes : activityUpdateSigningBytes)(challenge,value),w);
   const {release,config,guard,projectDigest}=await qualifiedProvider(pending.deadline_ms);
   const token=await w.run(()=>unseal(exact.token_ciphertext,exact.token_nonce,encryptionKey(),
    activityTargetTokenAAD(credential.id,exact.original_json)));
   need(/^(?:[a-f0-9]{2}){16,2048}$/.test(token));
   const body=playback ? privatePlaybackBody(original,sourceTimestamp,playbackForBuild(playback,exact.build),revision,observed,sourceExpires,guard(),exact.build)
    : neutralBody(exact.attributes_utf8_b64u,observed,sourceExpires,guard());
   const provider=openRealmProvider(release.environment,config,guard);
   let authorization:string;
   try {authorization=await w.run(()=>provider.authorizeProvider());}
   finally {provider.close();}
   const claimID=crypto.randomUUID();
   const targetFence=`EXISTS(SELECT 1 ${foundGrant} AND a.original_json=? AND a.distribution_receipt_sha256=? AND a.token_ciphertext=?
    AND a.token_nonce=? AND r.role_core_public_key_spki_b64=? AND d.receipt_json=?${projectFence(projectDigest)})`;
   const targetFenceArguments=[...identity,exact.original_json,exact.distribution_receipt_sha256,
    exact.token_ciphertext,exact.token_nonce,exact.role_core_public_key_spki_b64,exact.distribution_receipt_json,
    ...(projectDigest?[projectAuthority!,projectDigest,pending.deadline_ms]:[])];
   guard();
   const mark=await w.run(()=>db.prepare(`UPDATE ordinary_activity_update_attempts SET state='dispatch_started',claim_id=?
    WHERE ${attemptScope} AND state='pending' AND request_json=? AND challenge_json=? AND deadline_ms>${sqlNow}
    AND ${noTerminal} AND ${newer} AND ${targetFence}`)
    .bind(claimID,...attempt,requestPin,pending.challenge_json,...target,...updateIdentity,revision,sourceTimestamp,...targetFenceArguments).run());
   if (mark.meta.changes!==1) {
    const order=await backpressure(projectDigest,false);
    if (order) return order;
   }
   need(mark.meta.changes===1);
   claimed={attempt,claimID};
   // Narrow the revocation/rotation edge after the one-shot reservation.
   const fence=await w.run(()=>db.prepare(`SELECT 1 WHERE ${targetFence} AND ${noTerminal}
    AND EXISTS(SELECT 1 FROM ordinary_activity_update_attempts WHERE ${attemptScope} AND claim_id=?
     AND state='dispatch_started' AND deadline_ms>${sqlNow})`)
    .bind(...targetFenceArguments,...target,...attempt,claimID).first());
   need(fence);
   const at=guard();
   const url=(release.environment==="sandbox"?"https://api.sandbox.push.apple.com":"https://api.push.apple.com")+"/3/device/"+token;
   const outcome=await fetcher(url,{method:"POST",redirect:"manual",signal:AbortSignal.any([w.signal,AbortSignal.timeout(pending.deadline_ms-at)]),
    headers:{authorization:"bearer "+authorization,"apns-push-type":"liveactivity","apns-topic":ACTIVITY_APNS_TOPIC,"apns-priority":"5",
     "apns-expiration":String(Math.floor(pending.deadline_ms/1000)),"content-type":"application/json"},body});
   rejectRedirect(outcome);
   const status=outcome.status; need(Number.isInteger(status)&&status>=100&&status<=599);
   const state=status===200?"provider_accepted":"provider_rejected";
   const finish=db.prepare(`UPDATE ordinary_activity_update_attempts SET state=?,provider_status=?
    WHERE ${attemptScope} AND claim_id=? AND state='dispatch_started'`).bind(state,status,...attempt,claimID);
   const prune=db.prepare(`DELETE FROM ordinary_activity_update_attempts WHERE ${updateScope}
    AND revision<? AND EXISTS(SELECT 1 FROM ordinary_activity_update_attempts WHERE ${attemptScope} AND claim_id=? AND state=?)`)
    .bind(...updateIdentity,revision,...attempt,claimID,state);
   const reason=status===200 ? undefined : await w.run(()=>readApnsRejectionReason(outcome)).catch(()=>undefined);
   const statements=[finish,prune];
   // Erase token custody but retain the exact predecessor for a native replacement
   // within its original immutable scope. Empty targets can never be dispatched.
   if (isInvalidTokenReason(status,reason)) statements.push(db.prepare(`UPDATE ordinary_activity_targets SET token_nonce='',token_ciphertext='' WHERE ${targetScope} AND registration_operation_id=?
    AND EXISTS(SELECT 1 FROM ordinary_activity_update_attempts WHERE ${attemptScope} AND claim_id=? AND state=?)`)
    .bind(...target,value.registration_operation_id,...attempt,claimID,state));
   const [saved]=await db.batch(statements);
   need(saved.meta.changes===1);
   if (status!==200) console.warn({event:"live_activity_provider_rejected",operation_id:value.operation_id,provider_status:status,reason});
   guard();
   return Response.json({version:1,state,operation_id:value.operation_id,provider_status:status},{headers});
  } catch {
   if (claimed) {
    await db.prepare(`UPDATE ordinary_activity_update_attempts SET state='unknown' WHERE ${attemptScope}
     AND claim_id=? AND state='dispatch_started'`).bind(...claimed.attempt,claimed.claimID).run().catch(()=>{});
    return Response.json({version:1,state:"unknown"},{status:202,headers});
   }
   return Response.json({error:"live_activity_update_unavailable"},{status:503,headers});
  } finally {window?.close();}
 };
}

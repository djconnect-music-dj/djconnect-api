import {projectReleaseAuthority,type ProjectReleaseRuntimeConfig} from "../native-push/project-release-runtime";
import {buildApnsPayload, isInvalidTokenReason, type Fetcher} from "../apns";
import {base64Url, sha256Hex} from "../crypto";
import {readFirstKeyBody} from "../native-push/first-key-service";
import {markRegistrationError} from "../repositories/registrations";
import {canonical, need, SurfaceError} from "../surface-push/wire";
import type {AppEnv, Registration} from "../types";
import {boundedWork} from "../watch-moment/service";
import {admitOrdinaryAlertDelivery, ordinaryAskDJDecisionSQL, ordinaryAskDJEnabled, type OrdinaryAskDJFlags} from "./delivery";
import {
 askDJPublicationKey, decodeAskDJOriginal, decodeAskDJProof, ordinaryAskDJSigningBytes,
 outboundAskDJAudience, outboundAskDJChallengeMs, outboundAskDJExpiryMs, outboundAskDJPath,outboundMacAskDJPath, outboundAskDJUnavailable,
 type AskDJChallenge, type AskDJOriginal,
} from "./ask-dj-wire";
import {ordinaryAlertNowSQL as nowSQL, resolveOrdinaryPairedAlertIdentity} from "./paired-authority";
import {ordinaryMobileAlertSender} from "./provider";

type State="pending"|"reserved"|"dispatching"|"provider_accepted"|"provider_rejected"|"withheld";
type ReceiptRow={state:Exclude<State,"pending">;provider_status:number|null;retry_at_ms?:number|null};
const origin="https://api.djconnect.dev";
const headers={"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const noAdmission="ordinary_ask_dj_recipient_unavailable";
const conflict="ordinary_ask_dj_delivery_conflict";
const statusGraceMs=300_000;
const maxJournalRows=4096;
const maxInstallRows=64;
const maxProviderAttempts=3;
const exactJournal="publication_key=? AND ha_install_id=? AND credential_id=? AND transport_operation_id=?"
 +" AND pairing_generation=? AND original_sha256=? AND expires_at_ms=? AND nonce_sha256=? AND challenge_deadline_ms=?";
const livePublication="expires_at_ms>"+nowSQL+" AND challenge_deadline_ms>"+nowSQL;

/** Separate from the legacy Ask DJ entrypoint. Both delivery and consent have
 * to be available for the ordinary sender to reach APNs. */
export function dispatchOrdinaryAskDJRequest(request:Request, environment:unknown, now=Date.now,
 fetcher:Fetcher=fetch):Promise<Response>|undefined {
 const resource=new URL(request.url).pathname;
 const path=[outboundAskDJPath,outboundMacAskDJPath].find(prefix=>
  ["challenge","dispatch","status"].some(action=>resource===prefix+"/"+action));
 if (!path) return undefined;
 const platform=path===outboundMacAskDJPath ? "macos" : "ios";
 return (async()=>{
  try {
   const env=environment as AppEnv & OrdinaryAskDJFlags & ProjectReleaseRuntimeConfig, db=env.DB;
   const authority=projectReleaseAuthority(env);
   const current=()=>env.DB===db && ordinaryAskDJEnabled(env)
    && (platform==="ios" || env.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED==="1") && projectReleaseAuthority(env)===authority;
   need(current(),outboundAskDJUnavailable,503);
   need(request.method==="POST" && request.url===origin+resource && !request.headers.has("origin")
    && !request.headers.has("cookie"),"ordinary_ask_dj_route",404);
   const bearer=/^Bearer (djci_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization")??"")?.[1];
   need(bearer,outboundAskDJUnavailable,401);
   const signal=AbortSignal.any([request.signal,AbortSignal.timeout(10_000)]);
   let last=0;
   function time() {
    const at=now();
    need(current() && !signal.aborted && Number.isSafeInteger(at) && at>0 && at>=last,outboundAskDJUnavailable,503);
    last=at;
    return at;
   }
   const input=await boundedWork(readFirstKeyBody(request,4096,true),signal);
   time();
   const issuing=resource===path+"/challenge";
   const reading=resource===path+"/status";
   const proof=issuing ? null : await decodeAskDJProof(input,platform);
   const original=proof?.original ?? decodeAskDJOriginal(input,platform);
   const at=time();
   need(original.created_at_ms<=at+outboundAskDJChallengeMs
    && (reading ? at-original.expires_at_ms<statusGraceMs : at<original.expires_at_ms),outboundAskDJUnavailable,403);
   const identity=await resolveOrdinaryPairedAlertIdentity(db,bearer,original,time,outboundAskDJUnavailable,authority);
   const authoritySQL="("+identity.activeFence.sql+") AND ("+identity.distinctFence.sql+")";
   const authorityValues=[...identity.activeFence.values,...identity.distinctFence.values];
   const [key,digest]=await Promise.all([askDJPublicationKey(original),
    proof?.originalSha256 ?? sha256Hex(canonical(original))]);
   const journal=[key,original.ha_install_id,identity.credential.id,original.transport_operation_id,
    original.pairing_generation,digest,original.expires_at_ms];
   // A Relay rollout without migration retains the existing one-shot contract.
   const retrySchema=request.headers.get("X-DJConnect-Push-Retry")==="1"
    && await db.prepare(`SELECT count(*) AS present FROM pragma_table_info('ordinary_ask_dj_deliveries')
     WHERE name IN ('provider_attempts','retry_at_ms','retry_recipient_sha256')`).first<number>("present").catch(()=>0)===3;

   async function currentRecipient(original:AskDJOriginal) {
    const recipient=await db.prepare(`SELECT r.* FROM ordinary_alert_profile_bindings b JOIN registrations r ON r.id=b.registration_id
     WHERE b.ha_install_id=? AND b.device_id=? AND b.profile_binding=? AND b.credential_id=?
      AND b.pairing_generation=? AND b.apns_environment=?`)
     .bind(original.ha_install_id,original.device_id,original.profile_binding,identity.credential.id,
      original.pairing_generation,original.apns_environment).first<Registration>();
    need(recipient?.client_type===platform,noAdmission,403);
    const decision=await admitOrdinaryAlertDelivery(db,{
     credentialId:identity.credential.id,transportOperationId:original.transport_operation_id,
     pairingGeneration:original.pairing_generation,profileBinding:original.profile_binding,
    },{channel:"ask_dj",privateReply:original.notification.kind==="private_reply"},recipient,authority);
    need(decision && current() && !signal.aborted && original.created_at_ms>=decision.committed_at_ms,noAdmission,403);
    const retryRecipient=retrySchema ? await sha256Hex(canonical([
     recipient.id,recipient.apns_token_hash,recipient.apns_token_nonce,
     decision.recipient_generation,decision.sequence,decision.consent_generation,decision.committed_at_ms,
    ])) : null;
    return {recipient,fence:decision.providerFence,retryRecipient};
   }

   if (issuing) {
    const unclaimed=await db.prepare(`SELECT 1 WHERE ${authoritySQL} AND NOT EXISTS(${ordinaryAskDJDecisionSQL})`)
     .bind(...authorityValues,original.ha_install_id,original.device_id).first();
    time();
    need(!unclaimed,"ordinary_ask_dj_unclaimed",404);
    const {fence,retryRecipient}=await currentRecipient(original);
    const nonce=base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
    const nonceHash=await sha256Hex(nonce);
    const deadline=Math.min(time()+outboundAskDJChallengeMs,original.expires_at_ms,identity.pair.evidence_expires_at_ms);
    const [,written]=await db.batch([
     db.prepare(`DELETE FROM ordinary_ask_dj_deliveries WHERE expires_at_ms<=${nowSQL}-?`).bind(statusGraceMs),
     db.prepare(`INSERT INTO ordinary_ask_dj_deliveries (publication_key,ha_install_id,credential_id,transport_operation_id,
      pairing_generation,original_sha256,expires_at_ms,nonce_sha256,challenge_deadline_ms,state)
      SELECT ?,?,?,?,?,?,?,?,?,'pending' WHERE ${authoritySQL} AND ${fence.sql} AND ?>${nowSQL}
      AND (EXISTS(SELECT 1 FROM ordinary_ask_dj_deliveries WHERE publication_key=?) OR
       ((SELECT count(*) FROM ordinary_ask_dj_deliveries)<? AND
        (SELECT count(*) FROM ordinary_ask_dj_deliveries WHERE ha_install_id=?)<?))
      ON CONFLICT(publication_key) DO UPDATE SET nonce_sha256=excluded.nonce_sha256,challenge_deadline_ms=excluded.challenge_deadline_ms
       ${retrySchema?",state='pending',provider_status=NULL,retry_at_ms=NULL":""}
      WHERE original_sha256=excluded.original_sha256 AND credential_id=excluded.credential_id
       AND transport_operation_id=excluded.transport_operation_id AND pairing_generation=excluded.pairing_generation
       AND ((state='pending' AND challenge_deadline_ms<=${nowSQL}) ${retrySchema?`OR
        (state='provider_rejected' AND (provider_status=429 OR provider_status BETWEEN 500 AND 599)
         AND retry_at_ms<=${nowSQL} AND provider_attempts<${maxProviderAttempts} AND retry_recipient_sha256=?)`:""})`)
      .bind(...journal,nonceHash,deadline,...authorityValues,...fence.values,deadline,key,maxJournalRows,original.ha_install_id,maxInstallRows,
       ...(retrySchema?[retryRecipient]:[])),
    ]);
    need(written.meta.changes===1 && time()<deadline,conflict,409);
    const challenge:AskDJChallenge={version:1,audience:outboundAskDJAudience,original_sha256:digest,nonce,deadline_ms:deadline};
    return Response.json(challenge,{headers});
   }

   need(proof,outboundAskDJUnavailable,403);
   const coreKey=await crypto.subtle.importKey("spki",identity.spki,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
   const valid=await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},coreKey,proof.signature,
    ordinaryAskDJSigningBytes(proof.challenge,original));
   need(valid,outboundAskDJUnavailable,403);
   const nonceHash=await sha256Hex(proof.challenge.nonce);
   const exact=[...journal,nonceHash,proof.challenge.deadline_ms];
   async function readReceipt() {
    const row=await db.prepare(`SELECT state,provider_status${retrySchema?",retry_at_ms":""} FROM ordinary_ask_dj_deliveries
     WHERE (${exactJournal}) AND state<>'pending' AND expires_at_ms>${nowSQL}-? AND ${authoritySQL}`)
     .bind(...exact,statusGraceMs,...authorityValues).first<ReceiptRow>();
    need(row,outboundAskDJUnavailable,403);
    time();
    const state=row.state==="reserved" || row.state==="dispatching" ? "unknown" : row.state;
    return Response.json({version:1,state,provider_status:row.provider_status,
     ...(state==="provider_rejected" && row.retry_at_ms!=null ? {retry_at_ms:row.retry_at_ms} : {})},{headers});
   }
   if (reading) return await readReceipt();

   const deadline=proof.challenge.deadline_ms;
   const claimAt=time();
   need(claimAt<deadline && deadline<=Math.min(original.expires_at_ms,identity.pair.evidence_expires_at_ms,
    claimAt+outboundAskDJChallengeMs),conflict,409);
   const {recipient,fence,retryRecipient}=await currentRecipient(original);
   const send=ordinaryMobileAlertSender(env,recipient.apns_environment,now,fetcher);
   need(send,outboundAskDJUnavailable,503);
   const claimSQL="("+exactJournal+") AND ("+livePublication+") AND "+authoritySQL+" AND "+fence.sql;
   const claimValues=[...exact,...authorityValues,...fence.values];
   const reserved=retrySchema
    ? await db.prepare(`UPDATE ordinary_ask_dj_deliveries
     SET state='reserved',provider_attempts=provider_attempts+1,retry_recipient_sha256=?
     WHERE state='pending' AND ${claimSQL} AND provider_attempts<${maxProviderAttempts}
      AND (retry_recipient_sha256 IS NULL OR retry_recipient_sha256=?) RETURNING provider_attempts`)
     .bind(retryRecipient,...claimValues,retryRecipient).first<number>("provider_attempts")
    : (await db.prepare(`UPDATE ordinary_ask_dj_deliveries SET state='reserved'
      WHERE state='pending' AND ${claimSQL}`).bind(...claimValues).run()).meta.changes;
   need(reserved,conflict,409);

   const notification=original.notification;
   const privateReply=notification.kind==="private_reply";
   const expiry=Math.floor(original.expires_at_ms/1000);
   const payload=buildApnsPayload({
    locale:recipient.locale,
    event_type:!privateReply && notification.needs_confirmation ? "ask_dj_confirm" : "ask_dj_response",
    history_revision:privateReply ? undefined : notification.history_revision,
    client_message_id:notification.client_message_id ?? undefined,
    private_reply_expires_at:privateReply ? expiry : undefined,
    open_target:privateReply ? "ask_dj_private" : "ask_dj",
   });
   // The final state transition, producer proof and latest channel decision
   // belong to the same statement after decryption and immediately before APNs.
   let providerStatus:number|null=null;
   let invalidRecipient=false;
   let providerDelayMs=0;
   try {
    const reply=await boundedWork(send(recipient,payload,{
     expiresAt:Math.min(deadline,original.expires_at_ms),
     signal,
     headers:{"apns-expiration":String(expiry)},
     async beforeFetch() {
      need(time()<deadline,conflict,409);
      const entered=await db.prepare(`UPDATE ordinary_ask_dj_deliveries SET state='dispatching'
       WHERE state='reserved' AND ${claimSQL}`).bind(...claimValues).run();
      const enteredAt=time();
      need(entered.meta.changes===1 && enteredAt<deadline,conflict,409);
      return enteredAt;
     },
    }),signal);
    if (Number.isSafeInteger(reply.status) && reply.status>=100 && reply.status<=599) {
     providerStatus=reply.status;
     invalidRecipient=isInvalidTokenReason(reply.status,reply.reason);
     const retryAfter=reply.retryAfterMs;
     if (retryAfter!==undefined && Number.isSafeInteger(retryAfter) && retryAfter>=0 && retryAfter<=300_001)
      providerDelayMs=retryAfter;
    }
   } catch {
    // Nothing can return a reserved or entered effect to pending.
   }
   if (providerStatus===null) {
    await db.prepare(`UPDATE ordinary_ask_dj_deliveries SET state='withheld' WHERE state='reserved' AND (${exactJournal})`)
     .bind(...exact).run();
   } else {
    const retryCandidate=Date.now()+Math.max(reserved*1000,providerDelayMs);
    const retryAt=retrySchema && reserved<maxProviderAttempts && !invalidRecipient
     && (providerStatus===429 || (providerStatus>=500 && providerStatus<=599))
     && retryCandidate<Math.min(original.expires_at_ms,identity.pair.evidence_expires_at_ms) ? retryCandidate : null;
    await db.prepare(`UPDATE ordinary_ask_dj_deliveries SET state=?,provider_status=?${retrySchema?",retry_at_ms=?":""}
     WHERE state='dispatching' AND (${exactJournal})`)
     .bind(providerStatus===200?"provider_accepted":"provider_rejected",providerStatus,...(retrySchema?[retryAt]:[]),...exact).run();
    // Invalidate only the exact encrypted registration that APNs rejected.
    if (invalidRecipient) await markRegistrationError(db,recipient,"InvalidOrdinaryPushToken",true);
   }
   return await readReceipt();
  } catch (error) {
   return Response.json({error:error instanceof SurfaceError ? error.code : outboundAskDJUnavailable},
    {status:error instanceof SurfaceError ? error.status : 503,headers});
  }
 })();
}

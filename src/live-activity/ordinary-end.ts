import { rejectRedirect } from "../fetch-redirect";
import {base64Url,sha256Hex} from "../crypto";
import {authenticateInstallation} from "../native-push/installation-publisher";
import {readFirstKeyBody} from "../native-push/first-key-service";
import {unseal} from "../surface-push/crypto";
import {closed,hex,id} from "../surface-push/issuer-wire";
import {openRealmProvider} from "../surface-push/realm-provider";
import {encodeRichActivityUpdate,RICH_ACTIVITY_PROFILE} from "../surface-push/rich-activity-fragments";
import {canonical,need} from "../surface-push/wire";
import {RequestWindow} from "../../coordinator/host-app-wake-receiving/request-window";
import {activityTargetTokenAAD} from "./ordinary-target";
import type {ActivityTargetOriginal} from "./ordinary-target-wire";

import {ACTIVITY_APNS_TOPIC,attemptScope,clocks,headers,origin,parseActivityID,prove,retained,selectActivityDistribution,scope,sqlNow,targetScope,uuid,
 type ActivityProvider,type Attempt,type Realm,type Target} from "./ordinary-dispatch-support";
export {ACTIVITY_APNS_TOPIC,type ActivityProvider} from "./ordinary-dispatch-support";

export const ACTIVITY_END_PATH = "/v1/push/live-activity/ordinary/dispatch";
export const ACTIVITY_PREDECESSOR_PATH = ACTIVITY_END_PATH + "/retire-predecessor";
const once = `NOT EXISTS(SELECT 1 FROM ordinary_activity_end_attempts WHERE ${targetScope} AND state<>'pending')`;
export function activityEndSigningBytes(challenge:unknown,request:unknown):Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-ORDINARY-ACTIVITY-DISPATCH-V1","POST",ACTIVITY_END_PATH,challenge,request,
 ])));
}
/** Terminal and idempotent for the exact consent epoch, never a new right. */
export function activityWithdrawalSigningBytes(request:unknown):Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-ORDINARY-ACTIVITY-WITHDRAW-V1","POST",ACTIVITY_END_PATH+"/withdraw",request,
 ])));
}
export function activityPredecessorSigningBytes(request:unknown):Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-ORDINARY-ACTIVITY-RETIRE-PREDECESSOR-V1","POST",ACTIVITY_PREDECESSOR_PATH,request,
 ])));
}

function endBody(attributes:string,observed:number,expires:number,at:number):string {
 const epoch=978_307_200;
 const state=canonical({observedAt:observed/1000-epoch,expiresAt:expires/1000-epoch});
 const bytes=Uint8Array.from(atob(attributes.replaceAll("-","+").replaceAll("_","/")),char=>char.charCodeAt(0));
 const carrier=canonical({schema_version:1,profile_id:RICH_ACTIVITY_PROFILE,attributes_utf8_b64u:attributes,
  content_state_utf8_b64u:base64Url(state),source_observed_at_ms:observed,source_expires_at_ms:expires});
 return encodeRichActivityUpdate(new TextEncoder().encode(carrier),{attributes:bytes,observed,expires},"end",at);
}

/** Ordinary outbound-only terminal dispatch. Scope is restricted to ending the
 * exact existing ActivityKit target; its minimal content contains no product
 * metadata or rich fields. Must be called from deliberately composed private runtime. */
export function createOrdinaryActivityEndHttp(db:D1Database,providers:Readonly<Partial<Record<Realm,ActivityProvider>>>,
 encryptionKey:()=>string,current:()=>boolean,fetcher:typeof fetch=fetch,now=Date.now,authority?:string) {
 return async (request:Request):Promise<Response|undefined> => {
  const path=new URL(request.url).pathname;
  if (![ACTIVITY_END_PATH,ACTIVITY_END_PATH+"/challenge",ACTIVITY_END_PATH+"/withdraw",ACTIVITY_PREDECESSOR_PATH].includes(path)) return undefined;
  const isChallenge=path.endsWith("/challenge"), isWithdraw=path.endsWith("/withdraw");
  let window:RequestWindow|undefined;
  let claimed:{where:string[];claimID:string}|undefined;
  try {
   need(request.method==="POST" && request.url===origin+path && !request.headers.has("origin") && !request.headers.has("cookie"));
   const w=new RequestWindow(now,request.signal); window=w;
   const live=()=>current()&&!w.signal.aborted;
   const credential=await authenticateInstallation(request,db,live);
   const input=await w.run(()=>readFirstKeyBody(request,4096,true));
   if (path===ACTIVITY_PREDECESSOR_PATH) {
    closed(input,["version","request","neutral_core_signature_b64url"]);
    const value=input.request;
    closed(value,["version","transport_operation_id","consent_generation","session_binding_sha256",
     "predecessor_authorize_request_sha256","operation_id","issued_at_ms","expires_at_ms"]);
    need(input.version===1 && value.version===1 && live());
    id(value.transport_operation_id); uuid(value.consent_generation); uuid(value.operation_id);
    hex(value.session_binding_sha256); hex(value.predecessor_authorize_request_sha256);
    const {expires}=clocks(value,w.check());
    const identity=[credential.id,value.transport_operation_id];
    const principal=[...identity,credential.token_hash,credential.ha_install_id];
    const owner=`FROM native_paired_transport_originals p
     JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash
     WHERE p.credential_id=? AND p.operation_id=? AND p.credential_hash=? AND p.ha_install_id=?
     AND t.disabled=0 AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.distribution_receipt_sha256 IS NOT NULL
     AND p.evidence_expires_at_ms>${sqlNow} AND json_extract(p.receipt_json,'$.client_type')='ios'`;
    const pair=await w.run(()=>db.prepare(`SELECT p.core_public_spki,p.original_json,p.receipt_json,p.pair_binding ${owner}`)
     .bind(...principal).first<{core_public_spki:string; original_json:string; receipt_json:string; pair_binding:string}>());
    need(pair);
    await prove(pair.core_public_spki,input.neutral_core_signature_b64url,activityPredecessorSigningBytes(value),w);
    need(live() && w.check()<expires);
    const predecessor=[credential.id,pair.pair_binding,value.session_binding_sha256,value.predecessor_authorize_request_sha256];
    const match=`a.credential_id=? AND EXISTS(SELECT 1 FROM native_paired_transport_originals prior
     WHERE prior.credential_id=a.credential_id AND prior.operation_id=a.transport_operation_id AND prior.pair_binding=?)
     AND a.session_binding_sha256=? AND json_extract(a.original_json,'$.original_authorize_request_sha256')=?`;
    const fenced=`credential_id=? AND pair_binding=? AND session_binding_sha256=? AND authorize_request_sha256=? AND operation_id=?`;
    const noActiveEffect=(table:"ordinary_activity_update_attempts"|"ordinary_activity_end_attempts")=>`NOT EXISTS(
     SELECT 1 FROM ${table} effect JOIN ordinary_activity_targets a
      ON a.credential_id=effect.credential_id AND a.transport_operation_id=effect.transport_operation_id
      AND a.activity_id=effect.activity_id
     WHERE effect.state IN('dispatch_started','unknown') AND effect.deadline_ms>${sqlNow} AND ${match})`;
    // The retained-target predicate also fences every later provider claim.
    // Do not acknowledge while a previously claimed send can still be active.
    const [closedTarget]=await w.run(()=>db.batch([
     db.prepare(`INSERT INTO ordinary_activity_predecessor_retirements
      (credential_id,pair_binding,session_binding_sha256,authorize_request_sha256,consent_generation,operation_id)
      SELECT ?,?,?,?,?,? WHERE ?>${sqlNow} AND EXISTS(SELECT 1 ${owner}
       AND p.core_public_spki=? AND p.original_json=? AND p.receipt_json=? AND p.pair_binding=?)
      AND ${noActiveEffect('ordinary_activity_update_attempts')} AND ${noActiveEffect('ordinary_activity_end_attempts')}
      ON CONFLICT(credential_id,pair_binding,session_binding_sha256,authorize_request_sha256)
      DO UPDATE SET operation_id=excluded.operation_id
      WHERE operation_id=excluded.operation_id`)
      .bind(...predecessor,value.consent_generation,value.operation_id,expires,...principal,pair.core_public_spki,
       pair.original_json,pair.receipt_json,pair.pair_binding,...predecessor,...predecessor),
     db.prepare(`DELETE FROM ordinary_activity_targets AS a WHERE ${match}
      AND EXISTS(SELECT 1 FROM ordinary_activity_predecessor_retirements WHERE ${fenced})`)
      .bind(...predecessor,...predecessor,value.operation_id),
    ]));
    need(closedTarget.meta.changes===1 && live());
    return Response.json({version:1,state:"predecessor_retired",operation_id:value.operation_id,
     predecessor_authorize_request_sha256:value.predecessor_authorize_request_sha256},{headers});
   }
   if (isWithdraw) {
    closed(input,["version","request","role_core_signature_b64url"]);
    const value=input.request;
    closed(value,["version","transport_operation_id","consent_generation","operation_id","issued_at_ms","expires_at_ms"]);
    need(value.version===1 && input.version===1 && live()); id(value.transport_operation_id); uuid(value.consent_generation); uuid(value.operation_id);
    const {expires}=clocks(value,w.check());
    const identity=[credential.id,value.transport_operation_id], generation=value.consent_generation;
    const owner=`FROM ordinary_activity_roles r JOIN native_paired_transport_originals p
     ON p.credential_id=r.credential_id AND p.operation_id=r.transport_operation_id
     JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash
     WHERE r.credential_id=? AND r.transport_operation_id=? AND r.apple_key_sha256=p.apple_key_sha256
     AND p.credential_hash=? AND p.ha_install_id=? AND t.disabled=0`;
    const principal=[...identity,credential.token_hash,credential.ha_install_id];
    const role=await w.run(()=>db.prepare(`SELECT r.role_core_public_key_spki_b64 ${owner}`).bind(...principal).first<{role_core_public_key_spki_b64:string}>());
    need(role);
    await prove(role.role_core_public_key_spki_b64,input.role_core_signature_b64url,activityWithdrawalSigningBytes(value),w);
    need(live() && w.check()<expires);
    const [withdrawn]=await w.run(()=>db.batch([
     db.prepare(`INSERT INTO ordinary_activity_consent_withdrawals(credential_id,transport_operation_id,consent_generation)
      SELECT ?,?,? WHERE ?>${sqlNow} AND EXISTS(SELECT 1 ${owner} AND r.role_core_public_key_spki_b64=?)
      ON CONFLICT(credential_id,transport_operation_id,consent_generation) DO UPDATE SET consent_generation=excluded.consent_generation`)
      .bind(...identity,generation,expires,...principal,role.role_core_public_key_spki_b64),
     db.prepare(`DELETE FROM ordinary_activity_targets WHERE ${scope} AND consent_generation=?
      AND EXISTS(SELECT 1 FROM ordinary_activity_consent_withdrawals WHERE ${scope} AND consent_generation=?)`)
      .bind(...identity,generation,...identity,generation),
    ]));
    need(withdrawn.meta.changes===1 && live());
    return Response.json({version:1,state:"withdrawn",consent_generation:generation},{headers});
   }

   if (!isChallenge) closed(input,["version","request","challenge_id","role_core_signature_b64url"]);
   const value=isChallenge ? input : (input as Record<string,unknown>).request;
   closed(value,["version","event","transport_operation_id","activity_id","registration_operation_id","operation_id",
    "session_binding_sha256","consent_generation","original_authorize_request_sha256","issued_at_ms","expires_at_ms"]);
   need(value.version===1 && value.event==="end" && live());
   id(value.transport_operation_id); parseActivityID(value.activity_id); uuid(value.registration_operation_id); uuid(value.operation_id);
   hex(value.session_binding_sha256); uuid(value.consent_generation); hex(value.original_authorize_request_sha256);
   const {issued,expires}=clocks(value,w.check());
   const target=[credential.id,value.transport_operation_id,value.activity_id];
   const identity=[...target,value.registration_operation_id,value.consent_generation,value.session_binding_sha256,
    credential.token_hash,credential.ha_install_id];
   const retainedTarget=await w.run(()=>db.prepare(`SELECT a.original_json,a.attributes_utf8_b64u,a.distribution_receipt_sha256,a.expires_at_ms,
    a.token_ciphertext,a.token_nonce,r.role_core_public_key_spki_b64,r.role_core_key_thumbprint,p.evidence_expires_at_ms,d.build ${retained(authority)}`)
    .bind(...identity).first<Target>());
   need(retainedTarget && live());
   const original=JSON.parse(retainedTarget.original_json) as ActivityTargetOriginal;
   need(original.activity_id===value.activity_id && original.transport_operation_id===value.transport_operation_id &&
    original.operation_id===value.registration_operation_id && original.original_authorize_request_sha256===value.original_authorize_request_sha256 &&
    original.role_core_key_thumbprint===retainedTarget.role_core_key_thumbprint && original.consent_generation===value.consent_generation &&
    original.session_binding_sha256===value.session_binding_sha256);
   const deadline=Math.min(expires,w.check()+5000,retainedTarget.expires_at_ms,retainedTarget.evidence_expires_at_ms);
   const requestJSON=canonical(value), digest=await w.run(()=>sha256Hex(requestJSON));
   const attempt=[...target,value.operation_id];
   if (isChallenge) {
    const challenge={version:1,challenge_id:crypto.randomUUID(),nonce_b64url:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
     request_sha256:digest,deadline_ms:deadline};
    const [,created]=await w.run(()=>db.batch([
     db.prepare(`DELETE FROM ordinary_activity_end_attempts WHERE ${targetScope} AND state='pending' AND deadline_ms<=${sqlNow}`).bind(...target),
     db.prepare(`INSERT INTO ordinary_activity_end_attempts
      (credential_id,transport_operation_id,activity_id,operation_id,request_json,challenge_json,deadline_ms,state)
      SELECT ?,?,?,?,?,?,?,'pending' WHERE EXISTS(SELECT 1 ${retained(authority)} AND a.original_json=?)
      AND ${once} AND ?>${sqlNow} AND (SELECT count(*) FROM ordinary_activity_end_attempts WHERE ${targetScope})<4
      ON CONFLICT DO NOTHING`).bind(...attempt,requestJSON,canonical(challenge),deadline,...identity,retainedTarget.original_json,...target,deadline,...target),
    ]));
    need(created.meta.changes===1 && live() && w.check()<deadline);
    return Response.json(challenge,{headers});
   }
   closed(input,["version","request","challenge_id","role_core_signature_b64url"]); need(input.version===1);
   const pending=await w.run(()=>db.prepare(`SELECT request_json,challenge_json,deadline_ms FROM ordinary_activity_end_attempts
    WHERE ${attemptScope} AND state='pending' AND deadline_ms>${sqlNow}`).bind(...attempt).first<Attempt>());
   need(pending?.request_json===requestJSON && live() && pending.deadline_ms<=deadline);
   const challenge=JSON.parse(pending.challenge_json);
   need(challenge.challenge_id===input.challenge_id && challenge.request_sha256===digest && challenge.deadline_ms===pending.deadline_ms);
   await prove(retainedTarget.role_core_public_key_spki_b64,input.role_core_signature_b64url,activityEndSigningBytes(challenge,value),w);
   const release=await w.run(()=>selectActivityDistribution(db,original,retainedTarget.build,pending.deadline_ms,w.signal,now,authority,retainedTarget.distribution_receipt_sha256));
   need(release.signedEnvironmentReceiptSha256===retainedTarget.distribution_receipt_sha256);
   const selected=providers[release.environment];
   need(selected?.environment===release.environment && selected.topic===ACTIVITY_APNS_TOPIC && selected.APNS_TEAM_ID===release.team);
   const config=Object.freeze({...selected});
   const guard=()=>{
    const at=w.check();
    need(live() && Math.floor(at/1000)<Math.floor(pending.deadline_ms/1000) && at>=issued && providers[release.environment]===selected &&
     Object.entries(config).every(([name,expected])=>selected[name as keyof ActivityProvider]===expected));
    return at;
   };
   const token=await w.run(()=>unseal(retainedTarget.token_ciphertext,retainedTarget.token_nonce,encryptionKey(),
    activityTargetTokenAAD(credential.id,retainedTarget.original_json)));
   need(/^(?:[a-f0-9]{2}){16,2048}$/.test(token));
   // ActivityKit orders updates by their integer-second timestamps. A terminal
   // event cannot race a live claimed update or reuse the same source second.
   const provider=openRealmProvider(release.environment, config, guard);
   let authorization:string;
   try { authorization=await w.run(()=>provider.authorizeProvider()); }
   finally {provider.close();}
   const claimID=crypto.randomUUID();
   // Only retry a zero-row claim blocked by a prior update. The authenticated
   // end operation, deadline, current target and one-shot fence never change.
   // Never retry a SQL exception, an acquired claim or a provider request.
   let body:string;
   for (let waits=0; ; waits++) {
    const terminalSecond=Math.floor(guard()/1000);
    body=endBody(retainedTarget.attributes_utf8_b64u,terminalSecond*1000,pending.deadline_ms,guard());
    const mark=await w.run(()=>db.prepare(`UPDATE ordinary_activity_end_attempts SET state='dispatch_started',claim_id=?
     WHERE ${attemptScope} AND state='pending' AND request_json=? AND challenge_json=? AND deadline_ms>${sqlNow} AND ${once}
     AND NOT EXISTS(SELECT 1 FROM ordinary_activity_update_attempts WHERE ${targetScope} AND consent_generation=?
      AND state<>'pending' AND (source_timestamp>=? OR (state='dispatch_started' AND deadline_ms>${sqlNow})))
     AND EXISTS(SELECT 1 ${retained(authority)} AND a.original_json=? AND a.distribution_receipt_sha256=? AND a.token_ciphertext=?
      AND a.token_nonce=? AND r.role_core_public_key_spki_b64=?)`)
     .bind(claimID,...attempt,requestJSON,pending.challenge_json,...target,...target,value.consent_generation,terminalSecond,
      ...identity,retainedTarget.original_json,retainedTarget.distribution_receipt_sha256,
      retainedTarget.token_ciphertext,retainedTarget.token_nonce,retainedTarget.role_core_public_key_spki_b64).run());
    if (mark.meta.changes===1) break;
    need(mark.meta.changes===0 && waits<24);
    const prior=await w.run(()=>db.prepare(`SELECT MAX(source_timestamp) AS latest,
     MAX(CASE WHEN state='dispatch_started' AND deadline_ms>${sqlNow} THEN 1 ELSE 0 END) AS active
     FROM ordinary_activity_update_attempts WHERE ${targetScope} AND consent_generation=? AND state<>'pending'
     AND ${once}`).bind(...target,value.consent_generation,...target).first<{latest:number|null;active:number|null}>());
    need(prior && prior.latest!==null && (prior.active===1 || prior.latest>=terminalSecond));
    const at=guard();
    const delay=Math.max(prior.active ? Math.min(250,40*(waits+1)) : 1,(prior.latest+1)*1000-at);
    need(at+delay<Math.floor(pending.deadline_ms/1000)*1000);
    await w.run(()=>new Promise<void>(resolve=>setTimeout(resolve,delay)));
   }
   claimed={where:attempt,claimID};
   const at=guard();
   const url=(release.environment==="sandbox"?"https://api.sandbox.push.apple.com":"https://api.push.apple.com")+"/3/device/"+token;
   const outcome=await fetcher(url,{method:"POST",redirect:"manual",signal:AbortSignal.any([w.signal,AbortSignal.timeout(pending.deadline_ms-at)]),
    headers:{authorization:"bearer "+authorization,"apns-push-type":"liveactivity","apns-topic":ACTIVITY_APNS_TOPIC,"apns-priority":"5",
     "apns-expiration":String(Math.floor(pending.deadline_ms/1000)),"content-type":"application/json"},body});
   rejectRedirect(outcome);
   const status=outcome.status; need(Number.isInteger(status)&&status>=100&&status<=599);
   const state=status===200?"provider_accepted":"provider_rejected";
   const finish=db.prepare(`UPDATE ordinary_activity_end_attempts SET state=?,provider_status=?
    WHERE ${attemptScope} AND claim_id=? AND state='dispatch_started'`).bind(state,status,...attempt,claimID);
   if (status===200 || status===410) {
    const [saved]=await db.batch([finish,db.prepare(`DELETE FROM ordinary_activity_targets WHERE ${targetScope} AND registration_operation_id=?
     AND EXISTS(SELECT 1 FROM ordinary_activity_end_attempts WHERE ${attemptScope} AND claim_id=? AND state=?)`)
     .bind(...target,value.registration_operation_id,...attempt,claimID,state)]);
    need(saved.meta.changes===1);
   } else need((await finish.run()).meta.changes===1);
   guard();
   return Response.json({version:1,state,operation_id:value.operation_id,provider_status:status},{headers});
  } catch {
   if (claimed) {
    await db.prepare(`UPDATE ordinary_activity_end_attempts SET state='unknown' WHERE ${attemptScope}
     AND claim_id=? AND state='dispatch_started'`).bind(...claimed.where,claimed.claimID).run().catch(()=>{});
    return Response.json({version:1,state:"unknown"},{status:202,headers});
   }
   return Response.json({error:"live_activity_dispatch_unavailable"},{status:503,headers});
  } finally {window?.close();}
 };
}

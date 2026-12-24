import {selectWakeDistribution,currentCover} from "./ordinary-cover-distribution";
import {activityDistributions} from "../live-activity/ordinary-dispatch-support";
import { rejectRedirect } from "../fetch-redirect";
import {base64Url,sha256Hex} from "../crypto";
import {authenticateInstallation} from "../native-push/installation-publisher";
import {readFirstKeyBody} from "../native-push/first-key-service";
import {unseal} from "../surface-push/crypto";
import {bytes,closed,hex,id} from "../surface-push/issuer-wire";
import {canonical,need} from "../surface-push/wire";
import {BODY,decode,VERSION,type Input} from "../../coordinator/host-app-wake/wire";
import {SERVER_PREFIX} from "../../coordinator/host-app-wake-receiving/server-wire";
import {RequestWindow} from "../../coordinator/host-app-wake-receiving/request-window";
import {TARGET_REQUEST_HASH_HEADER} from "../../coordinator/host-app-wake-receiving/target-transport";
import {decodeNativeOriginal} from "../../coordinator/host-app-wake-receiving/wire";
import {selectOrdinaryProviderFamily} from "./ordinary-distribution";
import {ordinaryTargetAAD} from "./ordinary-target";
import type {OrdinaryHostWakeProvider as ProviderFamily} from "./ordinary-runtime";

export const ordinaryWakePrefix="/v1/push/host-app-wake/enrollment/ordinary/wake/";
const origin="https://api.djconnect.dev";
const headers={"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const sqlNow="CAST(unixepoch('subsec')*1000 AS INTEGER)";
const attemptSQL="credential_id=? AND role_operation_id=? AND wake_operation_id=?";
const roleSQL=`FROM ordinary_host_wake_role_jobs r
 JOIN native_paired_transport_originals p ON p.credential_id=r.credential_id AND p.operation_id=r.transport_operation_id
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash
 WHERE r.credential_id=? AND r.role_operation_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.pairing_generation=r.pairing_generation
  AND r.state='verified' AND r.native_evidence_expires_at_ms>${sqlNow} AND p.retired=0 AND p.distribution_receipt_sha256 IS NOT NULL AND p.receipt_json IS NOT NULL AND t.disabled=0
  AND p.evidence_expires_at_ms>${sqlNow}`;
type Realm="sandbox"|"production";
interface Role {native_evidence_expires_at_ms:number;evidence_expires_at_ms:number;role_core_public_key_spki_b64:string}
interface Target {
 original_json:string;distribution_receipt_sha256:string;build:string;token_ciphertext:string;token_nonce:string;
 paired_origin_challenge_id:string; lease_expires_at_ms:number|null;
}
interface Attempt {challenge_json:string;deadline_ms:number;admitted_origins_json:string}

export function ordinaryOutboundWakeSigningBytes(challenge:unknown,command:Input):Uint8Array<ArrayBuffer> {
 return Uint8Array.from(new TextEncoder().encode(canonical([
  "DJC-HOST-WAKE-ORDINARY-OUTBOUND-DISPATCH-V1","POST",ordinaryWakePrefix+"dispatch",challenge,command,
 ])));
}

/** Complementary content-free app background wake. It never uses an ActivityKit
 * token, starts an Activity, or carries a Session state through APNs. */
export function createOrdinaryOutboundWakeHttp(db:D1Database,providers:Readonly<Partial<Record<Realm,ProviderFamily>>>,
 encryptionKey:()=>string,current:()=>boolean,fetcher:typeof fetch=fetch,now=Date.now, catalog?:string) {
 const targetSQL=`FROM ordinary_host_wake_targets a JOIN ordinary_host_wake_role_jobs r
 ON r.credential_id=a.credential_id AND r.role_operation_id=a.role_operation_id
 JOIN native_paired_transport_originals p ON p.credential_id=r.credential_id AND p.operation_id=r.transport_operation_id
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash
 JOIN ${activityDistributions(catalog)} d ON d.signed_receipt_sha256=a.distribution_receipt_sha256
 WHERE a.credential_id=? AND a.role_operation_id=? AND p.credential_hash=? AND p.ha_install_id=? AND p.pairing_generation=r.pairing_generation
 AND r.state='verified' AND r.native_evidence_expires_at_ms>${sqlNow} AND p.retired=0 AND p.distribution_receipt_sha256 IS NOT NULL AND p.receipt_json IS NOT NULL AND t.disabled=0
 AND p.evidence_expires_at_ms>${sqlNow} AND a.state='registered' AND a.purpose_expires_at_ms>${sqlNow} AND ${currentCover(catalog,"a.witness_json")}
 AND COALESCE(json_extract(a.challenge_json,'$.lease_expires_at_ms'),a.purpose_expires_at_ms)>${sqlNow}
 AND a.paired_origin_challenge_id IS NOT NULL
 AND json_extract(a.witness_json,'$.session_binding_sha256')=json_extract(r.role_receipt_json,'$.session_binding_sha256')
 AND json_extract(a.witness_json,'$.consent_generation')=json_extract(r.role_receipt_json,'$.consent_generation')
 AND json_extract(a.witness_json,'$.original_authorize_request_sha256')=json_extract(r.role_receipt_json,'$.original_authorize_request_sha256')
 AND (json_extract(r.challenge_json,'$.resume') IS NULL OR
  json_extract(r.challenge_json,'$.selected_ha_origin_sha256')=json_extract(a.original_json,'$.selected_ha_origin_sha256'))
 AND json_extract(a.witness_json,'$.session_binding_sha256')=? AND NOT EXISTS(SELECT 1 FROM host_wake_ordinary_withdrawals w
  WHERE w.credential_id=a.credential_id AND w.transport_operation_id=p.operation_id
  AND w.consent_generation=json_extract(a.witness_json,'$.consent_generation') AND w.expires_at_ms>${sqlNow})`;
 return async(request:Request):Promise<Response|undefined>=>{
  const path=new URL(request.url).pathname;
  if (!path.startsWith(ordinaryWakePrefix)) return undefined;
  const action=path.slice(ordinaryWakePrefix.length), challengeAction=action==="challenge";
  let window:RequestWindow|undefined;
  let claimed:{attempt:string[];claimID:string;purposeID:string}|undefined;
  try {
   need(request.method==="POST" && (challengeAction || action==="dispatch") && request.url===origin+path &&
    !request.headers.has("origin")&&!request.headers.has("cookie"));
   const w=new RequestWindow(now,request.signal); window=w;
   const live=()=>current()&&!w.signal.aborted;
   const credential=await authenticateInstallation(request,db,live);
   const input=await w.run(()=>readFirstKeyBody(request,8192,true));
   closed(input,["version","role_operation_id","wake_operation_id","session_binding_sha256","wake_request_sha256",
    ...(challengeAction?[]:["nonce","deadline_ms","command","role_core_signature_b64url"])]);
   need(input.version===1 && live()); id(input.role_operation_id); id(input.wake_operation_id);
   hex(input.session_binding_sha256); hex(input.wake_request_sha256);
   const commandDigest=input.wake_request_sha256;
   const roleIdentity=[credential.id,input.role_operation_id,credential.token_hash,credential.ha_install_id];
   const attempt=[credential.id,input.role_operation_id,input.wake_operation_id];
   const targetIdentity=[...roleIdentity,input.session_binding_sha256];
   const role=await w.run(()=>db.prepare(`SELECT r.native_evidence_expires_at_ms,p.evidence_expires_at_ms,r.role_core_public_key_spki_b64 ${roleSQL}`)
    .bind(...roleIdentity).first<Role>());
   need(role && live());
   if (challengeAction) {
    const deadline=Math.min(w.check()+5000,role.evidence_expires_at_ms,role.native_evidence_expires_at_ms);
    const challenge={...input,nonce:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),deadline_ms:deadline};
    // The challenge contains a digest, not a purpose. Bind the eligible
    // origin proofs in the same statement so an old challenge can never
    // select the new ciphertext after a same-purpose lease change.
    const created=await w.run(()=>db.prepare(`INSERT INTO ordinary_host_wake_attempts
     (credential_id,role_operation_id,wake_operation_id,command_digest,challenge_json,deadline_ms,state,admitted_origins_json)
     SELECT ?,?,?,?,?,?,'pending',json_group_array(DISTINCT a.paired_origin_challenge_id) ${targetSQL}
     AND ?>${sqlNow} AND (SELECT count(*) FROM ordinary_host_wake_attempts WHERE credential_id=? AND role_operation_id=?
      AND state='pending' AND deadline_ms>${sqlNow})<8
     GROUP BY a.credential_id,a.role_operation_id HAVING count(DISTINCT a.paired_origin_challenge_id) BETWEEN 1 AND 64
     ON CONFLICT DO NOTHING`)
     .bind(...attempt,commandDigest,canonical(challenge),deadline,...targetIdentity,deadline,credential.id,input.role_operation_id).run());
    need(created.meta.changes===1 && live() && w.check()<deadline);
    return Response.json(challenge,{headers});
   }
   const command=decode("wake",input.command);
   need(command.operation_id===input.wake_operation_id && typeof input.role_core_signature_b64url==="string" &&
    await w.run(()=>sha256Hex(canonical(["DJC-HOST-WAKE-API-REQUEST-V1","POST",SERVER_PREFIX+"wake",command])))===commandDigest);
   const pending=await w.run(()=>db.prepare(`SELECT challenge_json,deadline_ms,admitted_origins_json FROM ordinary_host_wake_attempts WHERE ${attemptSQL}
    AND command_digest=? AND state='pending' AND admitted_origins_json IS NOT NULL AND deadline_ms>${sqlNow}`)
    .bind(...attempt,commandDigest).first<Attempt>());
   need(pending&&live());
   const {command:_command,role_core_signature_b64url:_signature,...challenge}=input;
   need(canonical(challenge)===pending.challenge_json && input.deadline_ms===pending.deadline_ms);
   const rawKey=Uint8Array.from(atob(role.role_core_public_key_spki_b64),char=>char.charCodeAt(0));
   need(rawKey.length===91);
   const key=await w.run(()=>crypto.subtle.importKey("spki",rawKey,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]));
   const signature=bytes(input.role_core_signature_b64url,64);
   need(await w.run(()=>crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},key,signature,ordinaryOutboundWakeSigningBytes(challenge,command))));
   const target=await w.run(()=>db.prepare(`SELECT a.original_json,a.distribution_receipt_sha256,a.token_ciphertext,a.token_nonce,a.paired_origin_challenge_id,d.build,
    json_extract(a.challenge_json,'$.lease_expires_at_ms') AS lease_expires_at_ms ${targetSQL}
    AND a.purpose_id=? AND a.paired_origin_challenge_id IN (SELECT value FROM json_each(?))`)
    .bind(...targetIdentity,command.purpose_id,pending.admitted_origins_json).first<Target>());
   need(target && live());
   const original=decodeNativeOriginal(JSON.parse(target.original_json));
   need(original.core_purpose_id===command.purpose_id && original.generation===command.generation && original.revision===command.revision);
   const expires=Math.min(pending.deadline_ms,original.original_wake_expires_at_ms,original.original_display_expires_at_ms,
    target.lease_expires_at_ms ?? original.original_wake_expires_at_ms);
   const release=await w.run(()=>selectWakeDistribution(db,{original,assertedBundleVersion:target.build,expiresAt:expires},now,w.signal,catalog,target.distribution_receipt_sha256));
   need(release.signedEnvironmentReceiptSha256===target.distribution_receipt_sha256 && original.target.host_bundle_id===release.bundle);
   const selected=providers[release.environment];
   need(selected);
   const config=Object.freeze({...selected});
   const guard=()=>{
    const at=w.check();
    need(live() && Math.floor(at/1000)<Math.floor(expires/1000) && providers[release.environment]===selected &&
     Object.entries(config).every(([name,expected])=>selected[name as keyof ProviderFamily]===expected));
    return at;
   };
   const token=await w.run(()=>unseal(target.token_ciphertext,target.token_nonce,encryptionKey(),
    ordinaryTargetAAD(credential.id,attempt[1],target.original_json,target.paired_origin_challenge_id)));
   need(/^(?:[a-f0-9]{2}){16,2048}$/.test(token));
   const provider=selectOrdinaryProviderFamily(release,{[release.environment]:config},guard);
   let authorization:string;
   try {authorization=await w.run(()=>provider.authorizeProvider());}
   finally {provider.close();}
   const claimID=crypto.randomUUID();
   guard();
   const mark=await w.run(()=>db.prepare(`UPDATE ordinary_host_wake_attempts SET state='dispatch_started',claim_id=?,admitted_origins_json=NULL
    WHERE ${attemptSQL} AND state='pending' AND challenge_json=? AND command_digest=? AND admitted_origins_json=? AND deadline_ms>${sqlNow} AND ?>${sqlNow}
     AND EXISTS(SELECT 1 ${targetSQL} AND a.purpose_id=? AND a.original_json=? AND a.token_ciphertext=? AND a.token_nonce=?
      AND a.distribution_receipt_sha256=? AND a.paired_origin_challenge_id=? AND r.role_core_public_key_spki_b64=?)`)
    .bind(claimID,...attempt,pending.challenge_json,commandDigest,pending.admitted_origins_json,expires,...targetIdentity,command.purpose_id,target.original_json,
     target.token_ciphertext,target.token_nonce,target.distribution_receipt_sha256,
     target.paired_origin_challenge_id,role.role_core_public_key_spki_b64).run());
   need(mark.meta.changes===1);
   claimed={attempt,claimID,purposeID:command.purpose_id};
   const at=guard();
   const apns=(release.environment==="sandbox"?"https://api.sandbox.push.apple.com":"https://api.push.apple.com")+"/3/device/"+token;
   const response=await fetcher(apns,{method:"POST",redirect:"manual",signal:AbortSignal.any([w.signal,AbortSignal.timeout(expires-at)]),
    headers:{authorization:"bearer "+authorization,"apns-push-type":"background","apns-topic":release.bundle,
     "apns-priority":"5","apns-expiration":String(Math.floor(expires/1000)),"content-type":"application/json"},body:BODY});
   rejectRedirect(response);
   const providerStatus=response.status;
   need(Number.isInteger(providerStatus) && providerStatus>=100 && providerStatus<=599);
   const outcome=providerStatus===200?"provider_accepted":"provider_rejected";
   const updated=await db.prepare(`UPDATE ordinary_host_wake_attempts SET state=?,provider_status=?
    WHERE ${attemptSQL} AND state='dispatch_started' AND claim_id=?`).bind(outcome,providerStatus,...attempt,claimID).run();
   need(updated.meta.changes===1);
   if (providerStatus===410) await db.prepare(`UPDATE ordinary_host_wake_targets SET state='withdrawn',token_ciphertext=NULL,token_nonce=NULL
    WHERE credential_id=? AND role_operation_id=? AND purpose_id=? AND token_ciphertext=? AND token_nonce=?`)
    .bind(credential.id,attempt[1],command.purpose_id,target.token_ciphertext,target.token_nonce).run();
   guard();
   return Response.json({version:VERSION,purpose_id:command.purpose_id,operation_id:command.operation_id,
    state:providerStatus===410?"withdrawn":"registered",generation:command.generation,revision:command.revision,
    expires_at_ms:original.original_wake_expires_at_ms,transport_expires_at_ms:expires,operation_state:outcome,provider_status:providerStatus},
    {headers:{...headers,[TARGET_REQUEST_HASH_HEADER]:commandDigest}});
  }catch{
   if (claimed) {
    await db.prepare(`UPDATE ordinary_host_wake_attempts SET state='unknown' WHERE ${attemptSQL}
     AND state='dispatch_started' AND claim_id=?`).bind(...claimed.attempt,claimed.claimID).run().catch(()=>{});
    return Response.json({version:VERSION,purpose_id:claimed.purposeID,operation_id:claimed.attempt[2],operation_state:"unknown"},{status:202,headers});
   }
   return Response.json({error:"host_wake_ordinary_dispatch_unavailable"},{status:503,headers});
  }finally{window?.close();}
 };
}

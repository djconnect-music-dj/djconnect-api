/** Optional private caller path. A same-write receipt carries storage facts
 * only; it is not the independent Core witness or a role/recipient grant. */
import {sha256Hex} from "../crypto";
import type {RegisterRequest} from "../types";

const id=/^[A-Za-z0-9._~-]{1,160}$/;
const digest=/^[a-f0-9]{64}$/;
export const ordinaryWatchPendingTopic="dev.djconnect.ios.watch";
export interface OrdinaryWatchAckCapture {
 readonly operation:string;
 readonly installation:string;
 readonly ownerHash:string;
 readonly deviceId:string;
}

export async function planOrdinaryWatchAckWrite(db:D1Database,capture:Readonly<OrdinaryWatchAckCapture>,
 input:RegisterRequest,credential:string,topic:string,tokenHash:string,writeNonce:string,now=Date.now) {
 const at=now(), selected=Object.freeze({...capture});
 const {operation,installation,ownerHash,deviceId}=selected;
 if(Object.keys(selected).length!==4||typeof operation!=="string"||!id.test(operation)||
  typeof installation!=="string"||!id.test(installation)||typeof ownerHash!=="string"||!digest.test(ownerHash)||
  typeof deviceId!=="string"||!/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(deviceId)||
  installation!==input.ha_install_id||ownerHash!==input.ha_user_hash||deviceId!==input.device_id||
  !id.test(credential)||input.client_type!=="watchos"||input.registration_receipt_version!==1||
  input.apns_environment!=="production"||input.app_bundle_id!==ordinaryWatchPendingTopic||topic!==ordinaryWatchPendingTopic||
  !Array.isArray(input.categories)||input.categories.length!==0||input.replaces_revoked_registration_id!==undefined||
  input.moment_owner_hash!==undefined||!Number.isSafeInteger(at)||at<1||!digest.test(tokenHash)||!writeNonce) return null;
 const nonceDigest=await sha256Hex(writeNonce);
 return db.prepare(`INSERT INTO watch_ordinary_ack_receipts_v1
  (operation,registration,installation,owner_hash,device,credential,topic,token_sha256,nonce_sha256,issued_ms,expires_ms)
  SELECT ?,r.id,r.ha_install_id,r.ha_user_hash,r.device_id,?,r.topic,r.apns_token_hash,?,?,?
  FROM registrations r WHERE r.ha_install_id=? AND r.ha_user_hash=? AND r.device_id=? AND r.topic=? AND r.app_bundle_id=?
  AND r.apns_token_nonce=? AND r.apns_token_hash=? AND r.apns_environment='production' AND r.client_type='watchos'
  AND r.registration_receipt_version=1 AND r.categories_json='[]' AND r.disabled=0 AND r.invalid=0
  AND r.moment_owner_hash IS NULL AND r.moment_opt_in_id IS NULL
  AND CAST(unixepoch('subsec')*1000 AS INTEGER)<?
  AND EXISTS(SELECT 1 FROM install_tokens i WHERE i.id=? AND i.ha_install_id=r.ha_install_id
    AND i.disabled=0 AND (i.ha_user_hash IS NULL OR i.ha_user_hash=r.ha_user_hash))
  AND NOT EXISTS(SELECT 1 FROM protected_watch_registrations p WHERE p.installation=r.ha_install_id AND p.device=r.device_id)
  AND NOT EXISTS(SELECT 1 FROM ordinary_push_revocations v WHERE v.ha_install_id=r.ha_install_id
    AND v.device_id=r.device_id AND v.client_type=r.client_type AND v.replaced_by IS NULL)
  RETURNING operation`).bind(operation,credential,nonceDigest,at,at+30_000,installation,ownerHash,
   deviceId,topic,topic,writeNonce,tokenHash,at+30_000,credential);
}

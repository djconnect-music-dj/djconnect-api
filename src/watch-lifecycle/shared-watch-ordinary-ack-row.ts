/** Shared exact current-write comparison. Raw nonce is private SQL input only. */
import {sha256Hex} from "../crypto";
import {canonical} from "../surface-push/wire";
import {boundedWork} from "../watch-moment/service";
import {ordinaryWatchPendingTopic} from "./shared-watch-ordinary-ack-write";

export interface Receipt {
 operation:string;registration:string;installation:string;owner_hash:string;device:string;credential:string;topic:string;
 token_sha256:string;nonce_sha256:string;issued_ms:number;expires_ms:number;
}
export type Match=Receipt&{write_nonce:string};

export const sameWrite=`r.id=a.registration AND r.ha_install_id=a.installation AND r.ha_user_hash=a.owner_hash
 AND r.device_id=a.device AND r.topic=a.topic AND r.app_bundle_id=a.topic
 AND r.apns_token_hash=a.token_sha256 AND r.apns_environment='production' AND r.client_type='watchos'
 AND r.registration_receipt_version=1 AND r.categories_json='[]' AND r.disabled=0 AND r.invalid=0
 AND r.moment_owner_hash IS NULL AND r.moment_opt_in_id IS NULL
 AND NOT EXISTS(SELECT 1 FROM protected_watch_registrations p WHERE p.installation=r.ha_install_id AND p.device=r.device_id)
 AND NOT EXISTS(SELECT 1 FROM ordinary_push_revocations v WHERE v.ha_install_id=r.ha_install_id
     AND v.device_id=r.device_id AND v.client_type=r.client_type AND v.replaced_by IS NULL)
 AND EXISTS(SELECT 1 FROM install_tokens i WHERE i.id=a.credential AND i.ha_install_id=a.installation
     AND i.disabled=0 AND (i.ha_user_hash IS NULL OR i.ha_user_hash=a.owner_hash))`;
export const wall="CAST(unixepoch('subsec')*1000 AS INTEGER)";

type Scope = Readonly<{operation:string;installation:string;ownerHash:string;deviceId:string;credentialId:string}>;
type ExpectedWrite = Readonly<{registrationId:string;tokenSha256:string}>;

export async function readExactWatchAckRow(db:D1Database, scope:Scope, signal:AbortSignal, expected?:ExpectedWrite) {
 const filter=expected ? " AND a.registration=? AND a.token_sha256=?" : "";
 return boundedWork(db.prepare(`SELECT a.operation,a.registration,a.installation,a.owner_hash,a.device,a.credential,
  a.topic,a.token_sha256,a.nonce_sha256,a.issued_ms,a.expires_ms,r.apns_token_nonce AS write_nonce
  FROM watch_ordinary_ack_receipts_v1 a JOIN registrations r ON r.id=a.registration
  WHERE a.operation=? AND a.installation=? AND a.owner_hash=? AND a.device=? AND a.credential=?
   AND a.topic=? AND a.expires_ms>${wall} AND ${sameWrite}${filter}`)
  .bind(scope.operation,scope.installation,scope.ownerHash,scope.deviceId,scope.credentialId,ordinaryWatchPendingTopic,
   ...(expected ? [expected.registrationId,expected.tokenSha256] : [])).first<Match>(),signal);
}

export async function compareAndSanitizeWatchAck(row:Match) {
 const {write_nonce:nonce,operation,registration,installation,owner_hash,device,credential,topic,
  token_sha256,nonce_sha256,issued_ms,expires_ms}=row;
 if(!nonce||await sha256Hex(nonce)!==nonce_sha256)return null;
 const receipt={operation,registration,installation,owner_hash,device,credential,topic,token_sha256,nonce_sha256,issued_ms,expires_ms};
 return {receipt:Object.freeze(receipt),receiptDigest:await sha256Hex(canonical([
  "DJC-WATCH-PRIVATE-ORDINARY-ACK-RECEIPT-V1",receipt]))};
}

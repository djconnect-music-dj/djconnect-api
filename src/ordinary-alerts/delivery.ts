import {ordinaryMacPairedEligibilitySQL} from "../native-push/ordinary-mac-distribution";
import {pairedMobileReleaseEligibilitySQL} from "../host-wake-receiving/ordinary-distribution";
import {sha256Hex} from "../crypto";
import {canonical} from "../surface-push/wire";
import type {Registration} from "../types";

type Channel = {channel:"ask_dj";privateReply:boolean} | {channel:"dj_moments_v1"};

/** Coordinates supplied by the already authenticated and signed Core publication. */
export interface OrdinaryAlertProducer {
 readonly credentialId: string;
 readonly transportOperationId: string;
 readonly pairingGeneration: string;
 readonly profileBinding: string;
}

interface AdmissionRow {
 recipient_generation: number;
 sequence: number;
 consent_generation: string;
 committed_at_ms: number;
}

const nowSQL="CAST(unixepoch('subsec')*1000 AS INTEGER)";
const activePair=`p.retired=0 AND p.evidence_expires_at_ms>${nowSQL} AND p.receipt_json IS NOT NULL AND p.core_public_spki IS NOT NULL`;
const admittedRecipient=(platform:"ios"|"macos",authority?:string)=>{
 const [kind,bundle,catalog]=platform==="macos"
  ? ["macos","dev.djconnect.mac",ordinaryMacPairedEligibilitySQL(authority)]
  : ["ios","dev.djconnect.ios",pairedMobileReleaseEligibilitySQL(authority)];
 return `
 FROM ordinary_alert_profile_bindings b
 JOIN registrations current_recipient ON current_recipient.id=b.registration_id
 JOIN ordinary_alert_consent_receipts choice ON choice.sequence=(
  SELECT seq.sequence FROM ordinary_alert_consent_receipts seq WHERE seq.ha_install_id=b.ha_install_id
   AND seq.device_id=b.device_id AND seq.profile_binding=b.profile_binding AND seq.channel=?
  ORDER BY seq.sequence DESC LIMIT 1)
 JOIN native_paired_transport_originals p ON p.credential_id=b.credential_id AND p.ha_install_id=b.ha_install_id
  AND p.pair_binding=b.pair_binding AND p.pairing_generation=b.pairing_generation
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id
  AND t.token_hash=p.credential_hash AND t.disabled=0
 WHERE (b.ha_install_id=? AND b.device_id=? AND b.profile_binding=? AND b.credential_id=? AND b.pairing_generation=?)
  AND (p.operation_id=? AND ${activePair} AND ${catalog})
  AND (json_extract(p.original_json,'$.client_type')='${kind}' AND json_extract(p.original_json,'$.apns_environment')=b.apns_environment
   AND json_extract(p.original_json,'$.core_key_thumbprint')=b.core_key_thumbprint
   AND json_extract(p.original_json,'$.owner_binding')=? AND json_extract(p.original_json,'$.device_binding')=?)
  AND (choice.state='registered' AND choice.credential_id=b.credential_id
   AND choice.pairing_generation=b.pairing_generation AND choice.apns_environment=b.apns_environment)
  AND (current_recipient.id=? AND current_recipient.ha_install_id=b.ha_install_id
   AND current_recipient.device_id=b.device_id AND current_recipient.ha_user_hash=b.ha_user_hash
   AND current_recipient.client_type='${kind}' AND current_recipient.app_bundle_id='${bundle}'
   AND current_recipient.topic='${bundle}')
  AND (current_recipient.apns_environment=b.apns_environment AND b.apns_environment=?
   AND current_recipient.apns_token_hash=b.apns_token_hash AND current_recipient.apns_token_hash=?
   AND current_recipient.apns_token IS NULL AND current_recipient.apns_token_ciphertext=?
   AND current_recipient.apns_token_nonce=? AND current_recipient.apns_token_key_version=?
   AND current_recipient.disabled=0 AND current_recipient.invalid=0)
  AND (SELECT count(*) FROM registrations candidate WHERE candidate.ha_install_id=b.ha_install_id
   AND candidate.device_id=b.device_id AND candidate.client_type='${kind}' AND candidate.disabled=0 AND candidate.invalid=0)=1
  AND NOT EXISTS(SELECT 1 FROM native_paired_transport_originals other JOIN install_tokens oth
   ON oth.id=other.credential_id AND oth.ha_install_id=other.ha_install_id AND oth.token_hash=other.credential_hash AND oth.disabled=0
   WHERE other.ha_install_id=b.ha_install_id AND other.retired=0 AND other.receipt_json IS NOT NULL AND other.evidence_expires_at_ms>${nowSQL}
    AND json_extract(other.original_json,'$.device_binding')=?
    AND (other.credential_id<>p.credential_id OR other.operation_id<>p.operation_id))`;
};

/** Pins the latest signed channel decision and current encrypted recipient. The
 * returned fence belongs in the last query together with the producer proof. */
export async function admitOrdinaryAlertDelivery(db:D1Database,producer:OrdinaryAlertProducer,kind:Channel,r:Registration,authority?:string) {
 if (!(r.client_type==="ios" && /^djconnect-ios-[A-Za-z0-9]{12}$/.test(r.device_id)
       || r.client_type==="macos" && r.apns_environment==="sandbox" && /^djconnect-macos-[A-Za-z0-9]{12}$/.test(r.device_id)) || !/^[0-9a-f]{64}$/.test(producer.profileBinding)
    || !r.apns_token_ciphertext || !r.apns_token_nonce || !r.apns_token_key_version) return null;
 const [owner,device]=await Promise.all([
  sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-OWNER-V1",r.ha_install_id,producer.profileBinding])),
  sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-DEVICE-V1",r.ha_install_id,r.client_type,r.device_id])),
 ]);
 const filter=admittedRecipient(r.client_type,authority)+(kind.channel==="ask_dj" && kind.privateReply ? " AND choice.private_reply_readback=1" : "");
 const values=[kind.channel,r.ha_install_id,r.device_id,producer.profileBinding,producer.credentialId,producer.pairingGeneration,
  producer.transportOperationId,owner,device,r.id,r.apns_environment,r.apns_token_hash,r.apns_token_ciphertext,
  r.apns_token_nonce,r.apns_token_key_version,device];
 const row=await db.prepare("SELECT b.recipient_generation,choice.sequence,choice.consent_generation,choice.committed_at_ms"+filter)
  .bind(...values).first<AdmissionRow>();
 if (!row || !Number.isSafeInteger(row.recipient_generation) || row.recipient_generation<1
    || !Number.isSafeInteger(row.sequence) || row.sequence<1 || !/^[0-9a-f]{32}$/.test(row.consent_generation)
    || !Number.isSafeInteger(row.committed_at_ms) || row.committed_at_ms<1) return null;
 return Object.freeze({...row,providerFence:Object.freeze({
  sql:"EXISTS(SELECT 1"+filter+" AND b.recipient_generation=? AND choice.sequence=? AND choice.consent_generation=? AND choice.committed_at_ms=?)",
  values:Object.freeze([...values,row.recipient_generation,row.sequence,row.consent_generation,row.committed_at_ms]),
 })});
}

export interface OrdinaryAskDJFlags {
 readonly NATIVE_PAIRED_TRANSPORT_ENABLED?:string;
 readonly ORDINARY_ALERT_CONSENT_ENABLED?:string;
 readonly ORDINARY_ASK_DJ_ENABLED?:string;
 readonly ORDINARY_ASK_DJ_LEGACY_FENCE_ENABLED?:string;
 readonly ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED?:string;
}

export function ordinaryAskDJEnabled(env:OrdinaryAskDJFlags) {
 return env.NATIVE_PAIRED_TRANSPORT_ENABLED==="1" && env.ORDINARY_ALERT_CONSENT_ENABLED==="1"
  && env.ORDINARY_ASK_DJ_ENABLED==="1";
}

export function ordinaryAskDJLegacyFenceEnabled(env:OrdinaryAskDJFlags) {
 // A production rollback can disable sending while preserving signed OFF.
 return ordinaryAskDJEnabled(env) || env.ORDINARY_ASK_DJ_LEGACY_FENCE_ENABLED==="1";
}

/** A durable ON or OFF reserves a paired Apple device for signed delivery. A different
 * registration or profile must never regain unsigned delivery through fallback. */
export const ordinaryAskDJDecisionSQL="SELECT 1 FROM ordinary_alert_consent_receipts WHERE ha_install_id=? AND device_id=? AND channel='ask_dj'";

export async function hasOrdinaryAskDJDecision(db:D1Database,r:Pick<Registration,"ha_install_id"|"device_id"|"client_type">) {
 if (r.client_type!=="ios" && (r.client_type!=="macos" || !/^djconnect-macos-[A-Za-z0-9]{12}$/.test(r.device_id))) return false;
 const row=await db.prepare(ordinaryAskDJDecisionSQL).bind(r.ha_install_id,r.device_id).first();
 return row!==null;
}

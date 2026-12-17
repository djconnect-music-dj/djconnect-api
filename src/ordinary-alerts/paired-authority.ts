import {base64Encode, sha256Hex} from "../crypto";
import {pairedMobileReleaseEligibilitySQL} from "../host-wake-receiving/ordinary-distribution";
import {ordinaryMacPairedEligibilitySQL} from "../native-push/ordinary-mac-distribution";
import {findInstallTokenByBearer} from "../repositories/installTokens";
import {canonical, need} from "../surface-push/wire";

export interface OrdinaryPairedAlertIdentity {
 readonly ha_install_id: string;
 readonly install_credential_id: string;
 readonly transport_operation_id: string;
 readonly pairing_generation: string;
 readonly device_id: string;
 readonly client_type: "ios" | "macos";
 readonly profile_binding: string;
 readonly apns_environment: "sandbox" | "production";
}

interface Paired {
 core_public_spki: string;
 original_json: string;
 receipt_json: string;
 evidence_expires_at_ms: number;
 distribution_receipt_sha256: string;
}

export const ordinaryAlertNowSQL="CAST(unixepoch('subsec')*1000 AS INTEGER)";
const pairedSelect=(kind:OrdinaryPairedAlertIdentity["client_type"],authority?:string)=>`FROM native_paired_transport_originals p JOIN install_tokens t
 ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash AND t.disabled=0
 WHERE p.ha_install_id=? AND p.credential_id=? AND p.credential_hash=? AND p.operation_id=? AND p.pairing_generation=?
 AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.core_public_spki IS NOT NULL
 AND p.evidence_expires_at_ms>${ordinaryAlertNowSQL} AND ${kind==="ios" ? pairedMobileReleaseEligibilitySQL(authority) : ordinaryMacPairedEligibilitySQL(authority)}`;
const livePair=(kind:OrdinaryPairedAlertIdentity["client_type"],authority?:string)=>"EXISTS(SELECT 1 "+pairedSelect(kind,authority)+" AND p.core_public_spki=? AND p.original_json=? AND p.receipt_json=?"
 +" AND p.evidence_expires_at_ms=? AND p.distribution_receipt_sha256=?)";
const distinctPair=`NOT EXISTS(SELECT 1 FROM native_paired_transport_originals other JOIN install_tokens t2
 ON t2.id=other.credential_id AND t2.ha_install_id=other.ha_install_id AND t2.token_hash=other.credential_hash AND t2.disabled=0
 WHERE other.ha_install_id=? AND other.retired=0 AND other.receipt_json IS NOT NULL AND other.evidence_expires_at_ms>${ordinaryAlertNowSQL}
 AND json_extract(other.original_json,'$.device_binding')=? AND (other.credential_id<>? OR other.operation_id<>?))`;

/** Revalidates the original neutral iOS pair. Each caller must verify its own
 * signed transcript before the resolved key can authorize a channel effect. */
export async function resolveOrdinaryPairedAlertIdentity(db:D1Database,bearer:string,original:OrdinaryPairedAlertIdentity,
 now:()=>number,error:string,authority?:string) {
 need(original.client_type==="ios" || original.client_type==="macos" && original.apns_environment==="sandbox",error,403);
 now();
 need(/^djci_[A-Za-z0-9_-]{43}$/.test(bearer),error,401);
 const credential=await findInstallTokenByBearer(db,bearer);
 need(credential && credential.id===original.install_credential_id && credential.ha_install_id===original.ha_install_id,error,403);
 const principal=[original.ha_install_id,credential.id,credential.token_hash,original.transport_operation_id,original.pairing_generation];
 const pair=await db.prepare("SELECT p.core_public_spki,p.original_json,p.receipt_json,p.evidence_expires_at_ms,p.distribution_receipt_sha256 "+pairedSelect(original.client_type,authority))
  .bind(...principal).first<Paired>();
 need(pair && now()<pair.evidence_expires_at_ms,error,403);
 const saved=JSON.parse(pair.original_json), receipt=JSON.parse(pair.receipt_json);
 const spki=Uint8Array.from(atob(pair.core_public_spki),char=>char.charCodeAt(0));
 need(spki.byteLength===91 && base64Encode(spki)===pair.core_public_spki,error,403);
 const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",spki));
 const thumbprint=Array.from(digest,byte=>byte.toString(16).padStart(2,"0")).join("");
 const [ownerBinding,deviceBinding]=await Promise.all([
  sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-OWNER-V1",original.ha_install_id,original.profile_binding])),
  sha256Hex(canonical(["DJC-INSTALLATION-PAIRED-TRANSPORT-DEVICE-V1",original.ha_install_id,original.client_type,original.device_id])),
 ]);
 need(saved.version===1 && saved.client_type===original.client_type && saved.operation_id===original.transport_operation_id
  && saved.pairing_generation===original.pairing_generation && saved.apns_environment===original.apns_environment
  && saved.owner_binding===ownerBinding && saved.device_binding===deviceBinding
  && saved.core_key_thumbprint===thumbprint && receipt.core_key_thumbprint===thumbprint,error,403);
 need(receipt.version===1 && receipt.state==="registered" && receipt.audience==="djconnect-installation-paired-transport"
  && receipt.operation_id===original.transport_operation_id && receipt.pairing_generation===original.pairing_generation
  && receipt.ha_install_id===credential.ha_install_id && receipt.install_credential_id===credential.id
  && receipt.client_type===original.client_type && receipt.apns_environment===original.apns_environment
  && receipt.evidence_expires_at_ms===pair.evidence_expires_at_ms,error,403);
 return {credential,pair,spki,pairBinding:saved.pair_binding as unknown,thumbprint,
  activeFence:{sql:livePair(original.client_type,authority),values:[...principal,pair.core_public_spki,pair.original_json,pair.receipt_json,
   pair.evidence_expires_at_ms,pair.distribution_receipt_sha256]},
  distinctFence:{sql:distinctPair,values:[original.ha_install_id,deviceBinding,credential.id,original.transport_operation_id]}};
}

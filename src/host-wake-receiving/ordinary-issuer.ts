import {selectWakeDistribution,currentDistribution} from "./ordinary-cover-distribution";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { authenticateInstallation } from "../native-push/installation-publisher";
import { canonical, need } from "../surface-push/wire";
import type { ApnsEnvironment, InstallTokenRecord } from "../types";
import { RequestWindow } from "../../coordinator/host-app-wake-receiving/request-window";
import { selectOrdinaryProviderFamily } from "./ordinary-distribution";
import { resolveOrdinaryHostWakeWitness } from "./ordinary-paired-witness";
import type {OrdinaryHostWakeProvider as ProviderFamily} from "./ordinary-runtime";

export const ordinaryHostWakeReadinessPath = "/v1/push/host-app-wake/enrollment/readiness";
export const ordinaryHostWakeOfferPath = "/v1/push/host-app-wake/enrollment/ordinary/offer";
const origin = "https://api.djconnect.dev";
const headers = {"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const unavailable = "host_wake_ordinary_issuer_unavailable";
const nowSQL = "CAST(unixepoch('subsec')*1000 AS INTEGER)";

interface Offer {
 offer_id: string;
 original_json: string;
 paired_transport_sha256: string;
 assertion_counter: number;
 distribution_receipt_sha256: string;
 provider_key_id: string;
 expires_at_ms: number;
}

const scopeValues = (credential: InstallTokenRecord) => [credential.id,credential.token_hash,credential.ha_install_id];
const scopeSQL = "credential_id=? AND credential_hash=? AND ha_install_id=?";
/** Candidate ordinary issuer's own pre-SDK eligibility. Exact positive reads
 * require an actual issued offer, independently proven distribution, current
 * signed pair/session/consent and applicable provider. Do not mount before the
 * same-device native proof consumer is selected. This source does not send. */
export function createOrdinaryHostWakeIssuer(db: D1Database,
 providers: Readonly<Partial<Record<ApnsEnvironment, ProviderFamily>>>, current: () => boolean, now = Date.now, catalog?:string) {
 const readySQL = `EXISTS(SELECT 1 FROM host_wake_ordinary_witnesses w JOIN native_paired_transport_originals p
 ON p.credential_id=w.credential_id AND p.operation_id=w.transport_operation_id
 JOIN install_tokens t ON t.id=p.credential_id AND t.ha_install_id=p.ha_install_id AND t.token_hash=p.credential_hash AND t.disabled=0
 JOIN host_wake_ordinary_counters c ON c.apple_key_sha256=p.apple_key_sha256 AND c.counter=w.assertion_counter AND c.claim_id=w.claim_id
 WHERE p.credential_id=? AND p.credential_hash=? AND p.ha_install_id=? AND w.transport_operation_id=? AND w.operation_id=?
 AND w.paired_transport_sha256=? AND w.original_json=? AND w.assertion_counter=? AND w.state='verified'
 AND p.retired=0 AND p.receipt_json IS NOT NULL AND p.evidence_expires_at_ms>${nowSQL} AND w.expires_at_ms>=?
 AND w.expires_at_ms>${nowSQL} AND NOT EXISTS(SELECT 1 FROM ordinary_host_wake_role_jobs r
  WHERE r.credential_id=p.credential_id AND r.credential_hash=p.credential_hash AND r.ha_install_id=p.ha_install_id
  AND r.transport_operation_id=p.operation_id AND r.pairing_generation=p.pairing_generation AND r.state='verified'
  AND (r.role_core_public_key_spki_b64 IS NULL OR r.role_core_public_key_spki_b64<>w.role_core_public_key_spki_b64))
 AND ${currentDistribution(catalog)})`;
 return async (request: Request): Promise<Response | undefined> => {
  const url = new URL(request.url);
  const path = url.pathname;
  if (path !== ordinaryHostWakeReadinessPath && path !== ordinaryHostWakeOfferPath) return undefined;
  let window: RequestWindow | undefined;
  try {
   const w = new RequestWindow(now, request.signal);
   window = w;
   const isCurrent = () => current() && !w.signal.aborted;
   const get = path === ordinaryHostWakeReadinessPath;
   need(url.origin === origin && !url.username && !url.password && !url.hash &&
    !request.headers.has("origin") && !request.headers.has("cookie") && (get ? request.method === "GET" : request.method === "POST" && !url.search), unavailable, 503);
   const credential = await authenticateInstallation(request, db, isCurrent);
   const identity = scopeValues(credential);
   let previous: Offer | undefined;
   let original: unknown;
   if (get) {
    const platform = url.searchParams.get("platform"), environment = url.searchParams.get("apns_environment");
    need((platform === "ios" || platform === "ipados") && (environment === "sandbox" || environment === "production") &&
     url.search === `?platform=${platform}&apns_environment=${environment}` && request.body === null, unavailable, 503);
    const records = await w.run(() => db.prepare(`SELECT o.offer_id,o.original_json,o.paired_transport_sha256,o.assertion_counter,
     o.distribution_receipt_sha256,o.provider_key_id,o.expires_at_ms FROM ordinary_host_wake_enrollment_offers o
     WHERE o.credential_id=? AND o.credential_hash=? AND o.ha_install_id=? AND o.platform=? AND o.apns_environment=? AND o.expires_at_ms>${nowSQL}
      AND EXISTS(SELECT 1 FROM host_wake_ordinary_witnesses w JOIN native_paired_transport_originals p
       ON p.credential_id=w.credential_id AND p.operation_id=w.transport_operation_id
       JOIN host_wake_ordinary_counters c ON c.apple_key_sha256=p.apple_key_sha256 AND c.counter=w.assertion_counter AND c.claim_id=w.claim_id
       WHERE w.credential_id=o.credential_id AND w.transport_operation_id=o.transport_operation_id AND w.operation_id=o.witness_operation_id
       AND w.state='verified' AND w.expires_at_ms>${nowSQL}) LIMIT 2`)
     .bind(...identity,platform,environment).all<Offer>());
    need(records.results.length === 1, unavailable, 503);
    previous = records.results[0];
    original = JSON.parse(previous.original_json);
   } else {
    original = await w.run(() => readFirstKeyBody(request,2048,true));
   }
   const witness = await w.run(() => resolveOrdinaryHostWakeWitness(db,request,original,isCurrent,now));
   const evidence = await w.run(() => selectWakeDistribution(db,witness,now,w.signal,catalog));
   const selected = providers[evidence.environment];
   need(selected, unavailable, 503);
   const providerConfig = Object.freeze({...selected});
   const sameProvider = () => providers[evidence.environment] === selected &&
    Object.entries(providerConfig).every(([key,value]) => selected[key as keyof ProviderFamily] === value);
   const provider = selectOrdinaryProviderFamily(evidence,{[evidence.environment]:providerConfig},now);
   try { await w.run(() => provider.authorizeProvider()); }
   finally { provider.close(); }
   const key = providerConfig.APNS_KEY_ID;
   const source = canonical(witness.original), expires = witness.expiresAt;
   need(typeof key === "string" && sameProvider() && isCurrent() && w.check() < expires && witness.credentialID === credential.id &&
    witness.installationID === credential.ha_install_id, unavailable, 503);
   const prior = [...identity,witness.original.transport_operation_id,witness.original.operation_id];
   const context = [...prior,witness.scopeDigest,source,witness.assertionCounter,expires,evidence.signedEnvironmentReceiptSha256];
   if (get) {
    need(previous && previous.original_json === source && previous.paired_transport_sha256 === witness.scopeDigest &&
     previous.assertion_counter === witness.assertionCounter && previous.expires_at_ms === expires && previous.provider_key_id === key &&
     previous.distribution_receipt_sha256 === evidence.signedEnvironmentReceiptSha256, unavailable, 503);
    const currentOffer = await w.run(() => db.prepare(`SELECT 1 FROM ordinary_host_wake_enrollment_offers
     WHERE offer_id=? AND ${scopeSQL} AND expires_at_ms>? AND ${readySQL}`)
     .bind(previous!.offer_id,...identity,w.check(),...context).first());
    need(currentOffer && sameProvider() && isCurrent() && w.check() < expires, unavailable, 503);
    return Response.json({contract_version:1,ready:true,installation_id:credential.ha_install_id,
     platform:evidence.platform,apns_environment:evidence.environment},{headers});
   }
   const id = crypto.randomUUID();
   const prepared = await w.run(() => db.prepare(`INSERT INTO ordinary_host_wake_enrollment_offers
    (credential_id,credential_hash,ha_install_id,transport_operation_id,witness_operation_id,paired_transport_sha256,original_json,
     assertion_counter,platform,apns_environment,distribution_receipt_sha256,provider_key_id,offer_id,expires_at_ms)
    SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE ${readySQL} AND ?>${nowSQL}
    ON CONFLICT(credential_id,transport_operation_id,witness_operation_id) DO UPDATE SET offer_id=offer_id
    WHERE credential_hash=excluded.credential_hash AND ha_install_id=excluded.ha_install_id AND original_json=excluded.original_json
     AND paired_transport_sha256=excluded.paired_transport_sha256 AND assertion_counter=excluded.assertion_counter
     AND distribution_receipt_sha256=excluded.distribution_receipt_sha256 AND provider_key_id=excluded.provider_key_id
     AND expires_at_ms=excluded.expires_at_ms RETURNING offer_id`)
    .bind(...prior,witness.scopeDigest,source,witness.assertionCounter,evidence.platform,evidence.environment,
     evidence.signedEnvironmentReceiptSha256,key,id,expires,...context,expires).first<{offer_id:string}>());
   need(prepared && sameProvider() && isCurrent() && w.check() < expires, unavailable, 503);
   return Response.json({version:1,state:"offered",offer_id:prepared.offer_id,expires_at_ms:expires},{headers});
  } catch {
   return Response.json({error:unavailable},{status:503,headers});
  } finally { window?.close(); }
 };
}

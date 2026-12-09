import {projectReleaseAuthority,type ProjectReleaseRuntimeConfig} from "../native-push/project-release-runtime";
import type { Fetcher } from "../apns";
import { sha256Hex } from "../crypto";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { admitOrdinaryAlertDelivery } from "../ordinary-alerts/delivery";
import { ordinaryMobileAlertSender } from "../ordinary-alerts/provider";
import { SurfaceError } from "../surface-push/wire";
import type { AppEnv } from "../types";
import { createMomentOutboundProofStore } from "./outbound-proof";
import { boundedWork, createMomentTransport, momentAlertTopics } from "./service";
import type { MomentRegistration } from "./store";
import { canonical, CATEGORY, MomentError, need, VERSION } from "./wire";

const origin = "https://api.djconnect.dev";
const prefix = "/v1/push/moments/outbound/";
const limits = Object.freeze({capacity: 4096, installationCapacity: 512, recipientBurst: 10});
const headers = {"cache-control": "no-store", "x-content-type-options": "nosniff"};
type PortableMomentEnvironment = AppEnv & ProjectReleaseRuntimeConfig & {
 readonly NATIVE_PAIRED_TRANSPORT_ENABLED?: string;
 readonly ORDINARY_MOMENTS_ENABLED?: string;
 readonly ORDINARY_ALERT_CONSENT_ENABLED?: string;
 readonly ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED?: string;
};
type PortableRegistration = MomentRegistration & {
 readonly ordinaryAlert: NonNullable<Awaited<ReturnType<typeof admitOrdinaryAlertDelivery>>>;
};

/** Use the independently enrolled Apple pair and current recipient opt-in. */
export function dispatchPortablePairedMomentsRequest(request: Request, environment: unknown, now = Date.now,
 fetcher: Fetcher = fetch): Promise<Response> | undefined {
 const path = new URL(request.url).pathname;
 if (!path.startsWith(prefix)) return undefined;
 const env = environment as PortableMomentEnvironment;
 const db = env.DB;
 const authority=projectReleaseAuthority(env);
 const [, platform, action] = /^(ios|macos)\/(challenge|dispatch)$/.exec(path.slice(prefix.length)) ?? [];
 const clientType=platform==="macos" ? "macos" : "ios";
 const current = () => env.DB === db && env.NATIVE_PAIRED_TRANSPORT_ENABLED === "1"
  && env.ORDINARY_MOMENTS_ENABLED === "1" && env.ORDINARY_ALERT_CONSENT_ENABLED === "1"
  && (clientType==="ios" || env.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED==="1") && projectReleaseAuthority(env)===authority;
 return (async () => {
  try {
   need(clientType!=="macos" || env.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED==="1", "moment_route", 404);
   need(current(), "moment_unavailable", 503);
   need(request.method === "POST" && action && request.url === origin + path &&
    !request.headers.has("origin") && !request.headers.has("cookie"), "moment_route", 404);
   const bearer = /^Bearer (djci_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization") ?? "")?.[1];
   need(bearer, "moment_install_auth", 401);
   const signal = AbortSignal.any([request.signal, AbortSignal.timeout(10_000)]);
   const input = await boundedWork(readFirstKeyBody(request, 4096, true), signal);
   need(current(), "moment_unavailable", 503);
   const outbound = createMomentOutboundProofStore(db, now, clientType,authority);
   if (action === "challenge") {
    const challenge = await outbound.issue(bearer, input, signal);
    need(current(), "moment_unavailable", 503);
    return Response.json(challenge, {headers});
   }
   const proof = await outbound.verify(bearer, input, signal);
   const {event} = proof;
   const sender = ordinaryMobileAlertSender(env, proof.environment, now, fetcher);
   need(sender, "moment_unavailable", 503);
   const topic = momentAlertTopics[clientType];
   const recipient = await sha256Hex(canonical([event.ha_install_id, event.ha_user_hash, event.device_id, clientType]));
   const service = createMomentTransport({
    db, limits, now,
    assertCurrent() { proof.assertCurrent(); need(current(), "moment_authority_changed", 403); },
    async admit(original, mode, readSignal) {
     need(mode === "send" && canonical(original) === canonical(event), "moment_producer", 403);
     await proof.requireCurrent();
     const rows = await db.prepare(`SELECT * FROM registrations WHERE ha_install_id=? AND moment_owner_hash=? AND device_id=?
      AND client_type=? AND app_bundle_id=? AND topic=? AND apns_environment=? AND disabled=0 AND invalid=0 LIMIT 2`)
      .bind(event.ha_install_id, event.ha_user_hash, event.device_id, clientType, topic, topic, proof.environment).all<MomentRegistration>();
     need(!readSignal.aborted && rows.results.length === 1, "moment_recipient", 403);
     const registration = rows.results[0];
     const optIn = registration.moment_opt_in_id, eligibleSince = registration.moment_opt_in_at_ms;
     const categories: unknown = JSON.parse(registration.categories_json);
     need(Array.isArray(categories) && categories.includes(CATEGORY) && typeof optIn === "string" && /^[a-f0-9]{32}$/.test(optIn) &&
      typeof eligibleSince === "number" && Number.isSafeInteger(eligibleSince) && eligibleSince > 0, "moment_opt_out", 403);
     const ordinaryAlert = await admitOrdinaryAlertDelivery(db, proof.alertProducer, {channel:CATEGORY}, registration,authority);
     need(ordinaryAlert && !readSignal.aborted, "moment_opt_out", 403);
     const registrationBinding = await sha256Hex(canonical([registration.id, registration.apns_token_hash,
      registration.apns_environment, topic, optIn, eligibleSince,
      ordinaryAlert.recipient_generation, ordinaryAlert.sequence, ordinaryAlert.consent_generation]));
     proof.assertCurrent();
     return {event_hash: proof.eventHash, recipient_binding: recipient, registration_binding: registrationBinding,
      eligible_since_ms: Math.max(eligibleSince,ordinaryAlert.committed_at_ms), expires_at_ms: event.expires_at_ms,
      registration:{...registration,ordinaryAlert}};
    },
    send(registration, payload, context) {
     return sender(registration, payload, {...context, async beforeFetch() {
      await context.beforeFetch();
      const attempt = context.attempt;
      const row = registration as PortableRegistration;
      need(attempt, "moment_conflict", 409);
      // Neither a producer proof alone nor stale recipient admission can send.
      // Check both together with the existing reserved operation before APNs.
      const admitted = await db.prepare(`SELECT 1 FROM watch_moment_operations op JOIN registrations r ON r.id=?
       WHERE (op.operation_key=? AND op.lease_id=? AND op.state='dispatching' AND op.request_hash=?)
       AND (r.ha_install_id=? AND r.moment_owner_hash=? AND r.ha_user_hash IS ? AND r.device_id=? AND r.client_type=?)
       AND (r.app_bundle_id=? AND r.topic=? AND r.apns_environment=? AND r.apns_token_hash=?
        AND r.apns_token_ciphertext IS ? AND r.apns_token_nonce IS ? AND r.apns_token_key_version IS ?)
       AND (r.categories_json=? AND r.moment_opt_in_id=? AND r.moment_opt_in_at_ms=? AND r.disabled=0 AND r.invalid=0)
       AND (${proof.dispatchFence.sql}) AND ${row.ordinaryAlert.providerFence.sql}`)
       .bind(row.id, attempt.operation, attempt.lease, proof.eventHash, event.ha_install_id, event.ha_user_hash, row.ha_user_hash,
        event.device_id, clientType, topic, topic, row.apns_environment, row.apns_token_hash, row.apns_token_ciphertext,
        row.apns_token_nonce, row.apns_token_key_version, row.categories_json, row.moment_opt_in_id,
        row.moment_opt_in_at_ms, ...proof.dispatchFence.values, ...row.ordinaryAlert.providerFence.values).first();
      proof.assertCurrent();
      need(admitted && current() && !context.signal.aborted, "moment_authority_changed", 403);
      return now();
     }});
    },
   }, clientType);
   try { return Response.json(await service.dispatch(event, signal), {headers}); }
   finally { service.close(); }
  } catch (error) {
   const known = error instanceof SurfaceError || error instanceof MomentError;
   return Response.json({version: VERSION, error: known ? error.code : "moment_unavailable"},
    {status: known ? error.status : 503, headers});
  }
 })();
}

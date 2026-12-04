import type { Fetcher } from "../apns";
import { sha256Hex } from "../crypto";
import { readFirstKeyBody } from "../native-push/first-key-service";
import { createPairedTransportEnrollment, pairedTransportPrefix } from "../native-push/paired-transport";
import { SurfaceError } from "../surface-push/wire";
import type { AppEnv } from "../types";
import { createMomentOutboundProofStore } from "./outbound-proof";
import { existingRelaySender } from "./relay";
import { boundedWork, createMomentTransport, momentAlertTopics } from "./service";
import type { MomentRegistration } from "./store";
import { canonical, CATEGORY, MomentError, need, VERSION } from "./wire";

const origin = "https://api.djconnect.dev";
const prefix = "/v1/push/moments/outbound/";
const limits = Object.freeze({capacity: 4096, installationCapacity: 512, recipientBurst: 10});
const headers = {"cache-control": "no-store", "x-content-type-options": "nosniff"};

/** A single source-selectable ingress for paired transport and outbound Moments.
 * Shipping composition must also select the approved schema and real emitters. */
export function createPortablePairedMomentsHttp(env: AppEnv, now = Date.now, fetcher: Fetcher = fetch) {
 const db = env.DB;
 const enrollment = createPairedTransportEnrollment(db, () => env.DB === db);
 const sender = existingRelaySender(env, now, fetcher);
 return async (request: Request): Promise<Response | undefined> => {
  const path = new URL(request.url).pathname;
  if (path.startsWith(pairedTransportPrefix)) return enrollment(request);
  if (!path.startsWith(prefix)) return undefined;
  try {
   const [, clientType, action] = /^([a-z]+)\/(challenge|dispatch)$/.exec(path.slice(prefix.length)) ?? [];
   need(request.method === "POST" && (clientType === "ios" || clientType === "macos") && request.url === origin + path &&
    !request.headers.has("origin") && !request.headers.has("cookie"), "moment_route", 404);
   const bearer = /^Bearer (djci_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization") ?? "")?.[1];
   need(bearer && env.DB === db, "moment_install_auth", 401);
   const signal = AbortSignal.any([request.signal, AbortSignal.timeout(10_000)]);
   const input = await boundedWork(readFirstKeyBody(request, 4096, true), signal);
   const outbound = createMomentOutboundProofStore(db, clientType, now);
   if (action === "challenge") return Response.json(await outbound.issue(bearer, input, signal), {headers});
   const proof = await outbound.verify(bearer, input, signal);
   const {event} = proof;
   const topic = momentAlertTopics[clientType];
   const recipient = await sha256Hex(canonical([event.ha_install_id, event.ha_user_hash, event.device_id, clientType]));
   const service = createMomentTransport({
    db, limits, now,
    assertCurrent() { proof.assertCurrent(); need(env.DB === db, "moment_authority_changed", 403); },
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
     const registrationBinding = await sha256Hex(canonical([registration.id, registration.apns_token_hash,
      registration.apns_environment, topic, optIn, eligibleSince]));
     proof.assertCurrent();
     return {event_hash: proof.eventHash, recipient_binding: recipient, registration_binding: registrationBinding,
      eligible_since_ms: eligibleSince, expires_at_ms: event.expires_at_ms, registration};
    },
    send(registration, payload, context) {
     return sender(registration, payload, {...context, async beforeFetch() {
      await context.beforeFetch();
      const attempt = context.attempt;
      const row = registration as MomentRegistration;
      need(attempt, "moment_conflict", 409);
      // Neither a producer proof alone nor stale recipient admission can send.
      // Check both together with the existing reserved operation before APNs.
      const current = await db.prepare(`SELECT 1 FROM watch_moment_operations op JOIN registrations r ON r.id=?
       WHERE op.operation_key=? AND op.lease_id=? AND op.state='dispatching' AND op.request_hash=?
       AND r.ha_install_id=? AND r.moment_owner_hash=? AND r.ha_user_hash IS ? AND r.device_id=? AND r.client_type=?
       AND r.app_bundle_id=? AND r.topic=? AND r.apns_environment=? AND r.apns_token_hash=?
       AND r.apns_token_ciphertext IS ? AND r.apns_token_nonce IS ? AND r.apns_token_key_version IS ?
       AND r.categories_json=? AND r.moment_opt_in_id=? AND r.moment_opt_in_at_ms=? AND r.disabled=0 AND r.invalid=0
       AND ${proof.dispatchFence.sql}`)
       .bind(row.id, attempt.operation, attempt.lease, proof.eventHash, event.ha_install_id, event.ha_user_hash, row.ha_user_hash,
        event.device_id, clientType, topic, topic, row.apns_environment, row.apns_token_hash, row.apns_token_ciphertext,
        row.apns_token_nonce, row.apns_token_key_version, row.categories_json, row.moment_opt_in_id,
        row.moment_opt_in_at_ms, ...proof.dispatchFence.values).first();
      proof.assertCurrent();
      need(current && env.DB === db && !context.signal.aborted, "moment_authority_changed", 403);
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
 };
}

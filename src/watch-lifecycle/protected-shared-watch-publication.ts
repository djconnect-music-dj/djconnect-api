import type { Fetcher } from "../apns";
import { sha256Hex } from "../crypto";
import { parseStrictJson } from "../surface-push/wire";
import { boundedWork, momentAlertTopics } from "../watch-moment/service";
import { decodeEvent } from "../watch-moment/wire";
import { watchDispatchScopeBinding } from "./dispatch-identity";
import { captureSharedWatchRegistrationNegativeFence } from "./shared-watch-registration-transition";
import { openSharedWatchProviderOrder } from "./shared-watch-provider-order";
import { openSharedWatchAdmissionJournal } from "./shared-watch-admission-journal";
import type { SharedWatchEnrollmentAuthority } from "./protected-shared-watch-enrollment";
import {
  createProtectedWatchMomentActorDispatcher, protectedWatchMomentActorRequestSha256,
  protectedWatchMomentDispatchAudience, type ProtectedWatchMomentActorAdmission,
} from "./protected-moment-dispatcher";
import { watchMomentRole } from "./moment-recipient-admission";

const headers = {"cache-control":"no-store", "x-content-type-options":"nosniff"};
const denied = () => Response.json({error:"watch_moment_private_actor_unavailable"},{status:403,headers});
const uncertain = () => Response.json({error:"watch_moment_outcome_unknown"},{status:503,headers});

interface ReviewedPublication {
  /** Check current reviewed operator rollout, not a caller field, env boolean or release receipt alone. */
  assertEnabled(): void;
  authority: SharedWatchEnrollmentAuthority;
  /** A production owner must synchronously order every provider-invalidation path
   * for this protected row with the same stable actor BEFORE the invalidation becomes
   * visible. Migration 0039 blocks mutation but its generic pending flag is an
   * asynchronous D1 observation, not an actor-side guard. Never adapt the poll here. */
  captureRegistrationFence(admitted: Readonly<ProtectedWatchMomentActorAdmission>, nonceSha256: string): (() => void) | null;
  /** Existing deployment's protected APNs transport; no fallback to global fetch. */
  providerFetch: Fetcher;
}
function current(check: () => void) {
  const result: unknown = check();
  if (result === undefined) return;
  if (result instanceof Promise) void result.catch(()=>{});
  throw Error("watch_publication_requires_synchronous_authority");
}

/** Positive admission only. A matching token hash alone cannot survive token
 * ABA. The protected marker, owning Watch row and encrypted nonce must agree in
 * one statement. The raw nonce never leaves this function. */
export async function readCurrentWatchPublicationNonce(db: D1Database, admitted: Readonly<ProtectedWatchMomentActorAdmission>) {
  const binding=watchDispatchScopeBinding(admitted.scope);
  if (!binding) return null;
  const row=await db.prepare(`SELECT r.apns_token_nonce AS nonce
    FROM protected_watch_registrations p JOIN registrations r ON r.id=p.registration
      AND r.apns_token_nonce=p.nonce AND r.apns_token_hash=p.token_hash
      AND r.ha_install_id=p.installation AND r.device_id=p.device
    WHERE p.installation=? AND p.device=? AND p.scope=? AND p.registration=? AND p.token_hash=?
      AND p.pending_invalidation=0 AND r.client_type='watchos' AND r.ha_user_hash=? AND r.apns_environment=?
      AND r.topic=? AND r.app_bundle_id=r.topic
      AND r.disabled=0 AND r.invalid=0`).bind(admitted.scope.installation,admitted.deviceId,binding,
      admitted.selection.registration_id,admitted.selection.apns_token_sha256,admitted.haUserHash,
      admitted.selection.apns_environment,momentAlertTopics.watchos).first<{nonce:string}>();
  return typeof row?.nonce==="string" && row.nonce.length>0 ? sha256Hex(row.nonce) : null;
}

/** Named stable actor's server-side publication adapter. Call only in the same
 * actor that owns restore, preference OFF, retirement and lease CAS. The shared
 * enrollment RPC remains separate and cannot call this adapter. */
export function createSharedWatchPublication(reviewed?: ReviewedPublication) {
  const selected = reviewed && Object.freeze({...reviewed});
  return async (state: DurableObjectState, opaque: unknown, action: unknown, wire: unknown): Promise<Response> => {
    if (!selected || (action!=="publication_challenge" && action!=="publication_dispatch") ||
        typeof opaque!=="string" || !/^[A-Za-z0-9._~-]{1,8192}$/.test(opaque) ||
        typeof wire!=="string" || wire.length<1 || new TextEncoder().encode(wire).byteLength>4096) return denied();
    let dispatchStarted = false;
    try {
      current(selected.assertEnabled);
      const begin=Date.now(), signal=AbortSignal.timeout(8_000);
      const body=parseStrictJson(wire);
      const intent=Object.freeze({
        audience:protectedWatchMomentDispatchAudience, role:watchMomentRole, action,
        requestSha256:await protectedWatchMomentActorRequestSha256(action,body),
      });
      const event=decodeEvent(action==="publication_dispatch"?(body as {event:unknown}).event:body);
      const base=selected.authority;
      const verified=await boundedWork(base.verifyOutbound(opaque,intent,signal),signal);
      const matches=(value:Pick<ProtectedWatchMomentActorAdmission,"audience"|"role"|"action"|"requestSha256">)=>
        value.audience===intent.audience&&value.role===intent.role&&value.action===intent.action&&value.requestSha256===intent.requestSha256;
      if (!verified || !matches(verified) || verified.installation!==event.ha_install_id ||
          !Number.isSafeInteger(verified.machineGeneration) || verified.machineGeneration<1 ||
          !Number.isSafeInteger(verified.submitBeforeMs) || verified.submitBeforeMs-begin>30_000 ||
          verified.submitBeforeMs<=Date.now()) return denied();
      current(verified.assertCurrent);
      const resolved=await boundedWork(base.selectCurrent(Object.freeze({...verified}),intent,signal),signal);
      if (!resolved) return denied();
      const p=resolved.pinned;
      const admitted=Object.freeze({...resolved.admission,scope:Object.freeze({...resolved.admission.scope}),
        corePair:Object.freeze({...resolved.admission.corePair}),selection:Object.freeze({...resolved.admission.selection})});
      const scope=watchDispatchScopeBinding(admitted.scope);
      if (!scope || scope!==watchDispatchScopeBinding(p.scope) || admitted.scope.installation!==verified.installation ||
          !matches(admitted) || !verified.credentialId || p.credentialId!==verified.credentialId ||
          admitted.credentialId!==verified.credentialId || p.machineGeneration!==verified.machineGeneration ||
          p.deviceId!==admitted.deviceId || admitted.deviceId!==event.device_id || admitted.haUserHash!==event.ha_user_hash ||
          (p.realm!=="sandbox" && p.realm!=="production") || p.realm!==admitted.selection.apns_environment ||
          p.releaseReceiptSha256!==admitted.selection.protected_release_receipt_sha256 ||
          !Number.isSafeInteger(admitted.submitBeforeMs) || admitted.submitBeforeMs>verified.submitBeforeMs) return denied();
      const live=()=>{
        signal.throwIfAborted();
        const now=Date.now();
        if (now<begin || now>=admitted.submitBeforeMs || now>=event.expires_at_ms) throw Error("watch_publication_expired");
        current(selected.assertEnabled);
        current(verified.assertCurrent);
        current(admitted.assertCurrent);
      };
      live();
      const journal=await openSharedWatchAdmissionJournal(state,base.namespace,admitted.scope);
      live();
      const lease=journal?.guard({scope:admitted.scope,credentialId:admitted.credentialId,
        machineGeneration:verified.machineGeneration,deviceId:admitted.deviceId,realm:p.realm,releaseReceiptSha256:p.releaseReceiptSha256,
        corePair:admitted.corePair,selection:{registration_id:admitted.selection.registration_id,
          apns_token_sha256:admitted.selection.apns_token_sha256,consent_generation:admitted.selection.consent_generation}});
      if (!lease) return denied();
      lease();
      const config=base.actorConfig(state,p);
      if (!config || config.installation!==admitted.scope.installation || config.release.platform!=="watchos" ||
          config.release.distribution!==(p.realm==="sandbox"?"development":"testflight") ||
          config.release.apns_environment!==p.realm ||
          config.release.protected_release_receipt_sha256!==p.releaseReceiptSha256) return denied();
      const transition=await captureSharedWatchRegistrationNegativeFence(state,base.namespace,admitted.scope,
        admitted.selection.registration_id,admitted.selection.apns_token_sha256);
      if (!transition) return denied();
      const marker=()=>boundedWork(readCurrentWatchPublicationNonce(config.env.DB,admitted),signal);
      const nonce=await marker();
      if (!nonce) return denied();
      const registration=selected.captureRegistrationFence(admitted,nonce);
      if (!registration) return denied();
      const guard=()=>{
        live();
        lease();
        transition();
        current(registration);
      };
      guard();
      // Close changes between the initial joined read and capturing the actor
      // fences. These fences, not this second async read, guard the effect.
      if (await marker()!==nonce) return denied();
      guard();
      const providerOrder=await openSharedWatchProviderOrder(state,base.namespace,{scope:admitted.scope,
        registration:admitted.selection.registration_id,tokenSha256:admitted.selection.apns_token_sha256,
        nonceSha256:nonce,realm:p.realm});
      if(!providerOrder)return denied();
      providerOrder.assertUnblocked();
      guard();
      const orderedFetch=providerOrder.wrap(selected.providerFetch,guard);
      const handler=createProtectedWatchMomentActorDispatcher({
        ...config,actor:state,namespace:base.namespace,
        async authenticate(proof,expected,work) {
          if (proof!==opaque || !matches(expected) || work.aborted) return null;
          guard();
          return {...admitted,assertCurrent:guard};
        },
        providerFetch(input,init) {
          guard();
          if (action!=="publication_dispatch") throw Error("watch_publication_challenge_has_no_egress");
          return orderedFetch(input,init);
        },
      });
      guard();
      dispatchStarted=action==="publication_dispatch";
      const outcome=await boundedWork(handler.watchMoment(opaque,action,body,signal),signal);
      guard();
      return outcome;
    } catch {return dispatchStarted ? uncertain() : denied();}
  };
}

export default {fetch:()=>new Response(null,{status:404,headers})};

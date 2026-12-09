import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { parseStrictJson } from "../surface-push/wire";
import { boundedWork } from "../watch-moment/service";
import { watchDispatchScopeBinding, watchRestoreActorName, type WatchDispatchScope } from "./dispatch-identity";
import {
  createProtectedWatchMomentActorDispatcher, protectedWatchMomentActorRequestSha256,
  protectedWatchMomentDispatchAudience, type ProtectedWatchMomentActorAdmission,
} from "./protected-moment-dispatcher";
import { openSharedWatchAdmissionJournal } from "./shared-watch-admission-journal";
import { watchMomentRole } from "./moment-recipient-admission";
import type { AppEnv } from "../types";

const actions = ["pre_key_scope", "native_challenge", "native_register", "native_status"] as const;
type EnrollmentAction = typeof actions[number];
const maxRequestChars = 16_384;
const maxWorkMs = 8_000;
const maxLeaseMs = 30_000;
const headers = { "cache-control": "no-store", "x-content-type-options": "nosniff" };
const closedHttp = () => new Response(null, { status: 404, headers });
const denied = () => Response.json({ error: "watch_moment_private_actor_unavailable" }, { status: 403, headers });
const uncertain = () => Response.json({ error: "watch_moment_outcome_unknown" }, { status: 503, headers });
const encoder = new TextEncoder();
const digest = /^[a-f0-9]{64}$/;
const machineProof = /^[A-Za-z0-9._~-]{1,8192}$/;
const watchID = /^djconnect-watchos-[A-Za-z0-9]{12}$/;
type Selector = Parameters<typeof createProtectedWatchMomentActorDispatcher>[0];
type ActorConfig = Omit<NonNullable<Selector>, "actor" | "namespace" | "authenticate" | "providerFetch">;
type Intent = Pick<ProtectedWatchMomentActorAdmission, "audience" | "role" | "action" | "requestSha256">;

interface ScopePin {
  readonly credentialId: string;
  readonly machineGeneration: number;
  readonly realm: "sandbox" | "production";
  readonly scope: Readonly<WatchDispatchScope>;
  readonly deviceId: string;
  readonly releaseReceiptSha256: string;
}

/** Produced only by the existing installation-credential + protected machine
 * proof authority, never from unverified HTTP fields or an HA URL. The proof
 * is one outbound operation, not a long-lived enrollment or consent receipt. */
export interface VerifiedWatchInstallProof extends Intent {
  readonly installation: string;
  readonly credentialId: string;
  readonly machineGeneration: number;
  readonly submitBeforeMs: number;
  assertCurrent(): void;
}

export interface SharedWatchEnrollmentAuthority {
  readonly namespace: DurableObjectNamespace<SharedWatchEnrollmentActor>;
  // Must independently verify installation and action/body proof on both hops.
  verifyOutbound(proof: string, intent: Readonly<Intent>, signal: AbortSignal): Promise<VerifiedWatchInstallProof | null>;
  selectCurrent(verified: Readonly<VerifiedWatchInstallProof>, intent: Readonly<Intent>, signal: AbortSignal):
    Promise<{ pinned: ScopePin; admission: ProtectedWatchMomentActorAdmission } | null>;
  actorConfig(state: DurableObjectState, pin: Readonly<ScopePin>): ActorConfig | null;
}

type ServingEnv = Pick<AppEnv, "DB">;
type Select = (env: ServingEnv) => SharedWatchEnrollmentAuthority | null;
function selectClosed(): null { return null; }

function checkCurrent(assertCurrent: () => void): boolean {
  const result: unknown = assertCurrent();
  if (result === undefined) return true;
  if (result instanceof Promise) void result.catch(() => {});
  return false;
}

async function parse(proof: unknown, action: unknown, wire: unknown) {
  if (typeof proof !== "string" || !machineProof.test(proof) ||
      typeof action !== "string" || !(actions as readonly string[]).includes(action) ||
      typeof wire !== "string" || wire.length < 1 || wire.length > maxRequestChars ||
      encoder.encode(wire).byteLength > maxRequestChars) return null;
  try {
    const body = parseStrictJson(wire);
    const intent = Object.freeze({
      audience: protectedWatchMomentDispatchAudience, role: watchMomentRole,
      action: action as EnrollmentAction, requestSha256: await protectedWatchMomentActorRequestSha256(action as EnrollmentAction, body),
    });
    return { proof, action: action as EnrollmentAction, wire, body, intent };
  } catch { return null; }
}

type Parsed = NonNullable<Awaited<ReturnType<typeof parse>>>;

function sameIntent(value: Intent, intent: Intent) {
  return value.audience === intent.audience && value.role === intent.role &&
    value.action === intent.action && value.requestSha256 === intent.requestSha256;
}

async function currentOwner(authority: SharedWatchEnrollmentAuthority, request: Parsed,
  begin: number, signal: AbortSignal) {
  const verified = await boundedWork(authority.verifyOutbound(request.proof, request.intent, signal), signal);
  if (!verified || !sameIntent(verified, request.intent) ||
      !Number.isSafeInteger(verified.machineGeneration) || verified.machineGeneration < 1 ||
      !Number.isSafeInteger(verified.submitBeforeMs) ||
      verified.submitBeforeMs - begin > maxLeaseMs || Date.now() >= verified.submitBeforeMs ||
      !checkCurrent(verified.assertCurrent)) return null;
  const proof = Object.freeze({ ...verified });
  const selected = await boundedWork(authority.selectCurrent(proof, request.intent, signal), signal);
  if (!selected) return null;
  const { admission } = selected;
  const pin = Object.freeze({ ...selected.pinned, scope: Object.freeze({ ...selected.pinned.scope }) });
  const key = watchDispatchScopeBinding(pin.scope);
  if (!key || !watchID.test(pin.deviceId) || !digest.test(pin.releaseReceiptSha256) ||
      proof.installation !== pin.scope.installation || proof.credentialId !== pin.credentialId ||
      proof.machineGeneration !== pin.machineGeneration || !sameIntent(admission, request.intent) ||
      admission.credentialId !== proof.credentialId || admission.deviceId !== pin.deviceId ||
      watchDispatchScopeBinding(admission.scope) !== key ||
      admission.selection.apns_environment !== pin.realm ||
      admission.selection.protected_release_receipt_sha256 !== pin.releaseReceiptSha256 ||
      !Number.isSafeInteger(admission.submitBeforeMs) || admission.submitBeforeMs > proof.submitBeforeMs) return null;
  const admitted = Object.freeze({ ...admission, scope: Object.freeze({ ...admission.scope }),
    corePair: Object.freeze({ ...admission.corePair }), selection: Object.freeze({ ...admission.selection }) });
  const live = () => {
    const now = Date.now();
    return !signal.aborted && now >= begin && now < admitted.submitBeforeMs &&
      checkCurrent(proof.assertCurrent) && checkCurrent(admitted.assertCurrent);
  };
  if (!live()) return null;
  return { pin, admitted, live };
}

export async function forwardSharedWatchEnrollment(authority: SharedWatchEnrollmentAuthority | null,
  opaque: unknown, action: unknown, wire: unknown): Promise<Response> {
  if (!authority) return denied();
  let forwarded = false;
  try {
    const request = await parse(opaque, action, wire);
    if (!request) return denied();
    const begin = Date.now(), signal = AbortSignal.timeout(maxWorkMs);
    const selection = await currentOwner(authority, request, begin, signal);
    if (!selection) return denied();
    const name = await watchRestoreActorName(selection.pin.scope);
    if (!name || !selection.live()) return denied();
    const actor = authority.namespace.get(authority.namespace.idFromName(name));
    forwarded = request.action === "native_register" || request.action === "native_challenge";
    const response = await boundedWork(actor.watchEnrollment(request.proof, request.action, request.wire), signal);
    return selection.live() ? response : (forwarded ? uncertain() : denied());
  } catch {
    return forwarded ? uncertain() : denied();
  }
}

export async function runSharedWatchEnrollment(authority: SharedWatchEnrollmentAuthority | null, env: ServingEnv,
  state: DurableObjectState, opaque: unknown, action: unknown, wire: unknown): Promise<Response> {
  if (!authority) return denied();
  let handlerAcquired = false;
  try {
    const request = await parse(opaque, action, wire);
    if (!request) return denied();
    const begin = Date.now(), signal = AbortSignal.timeout(maxWorkMs);
    const selection = await currentOwner(authority, request, begin, signal);
    if (!selection) return denied();
    const { pin } = selection;
    const config = authority.actorConfig(state, pin);
    const name = await watchRestoreActorName(pin.scope);
    const expectedDistribution = pin.realm === "sandbox" ? "development" : "testflight";
    if (!config || !name || !state.id.equals(authority.namespace.idFromName(name)) || !selection.live() ||
      config.installation !== pin.scope.installation || config.env.DB !== env.DB ||
      config.release.platform !== "watchos" ||
      config.release.distribution !== expectedDistribution ||
      config.release.apns_environment !== pin.realm ||
      config.release.protected_release_receipt_sha256 !== pin.releaseReceiptSha256) return denied();
    const journal = await openSharedWatchAdmissionJournal(state, authority.namespace, pin.scope);
    if (!journal || !selection.live()) return denied();
    const admitted = selection.admitted;
    const lease = journal.guard({
      scope: pin.scope, credentialId: pin.credentialId, machineGeneration: pin.machineGeneration,
      deviceId: pin.deviceId, realm: pin.realm, releaseReceiptSha256: pin.releaseReceiptSha256,
      corePair: admitted.corePair, selection: {
        consent_generation: admitted.selection.consent_generation, registration_id: admitted.selection.registration_id,
        apns_token_sha256: admitted.selection.apns_token_sha256,
      },
    });
    if (!lease) return denied();
    const handler = createProtectedWatchMomentActorDispatcher({
      ...config, actor: state, namespace: authority.namespace,
      // No APNs merge or send capability in this initial enrollment-only lane.
      providerFetch: async () => { throw new Error("watch_apns_egress_disabled"); },
      async authenticate(opaqueValue, intent, work) {
        if (opaqueValue !== request.proof || !sameIntent(intent, request.intent) ||
            work.aborted || !selection.live()) return null;
        return { ...selection.admitted, assertCurrent() {
          if (!selection.live()) throw new Error("watch_admission_not_current");
          lease();
        } };
      },
    });
    handlerAcquired = request.action === "native_register" || request.action === "native_challenge";
    return await handler.watchMoment(request.proof, request.action, request.body, signal);
  } catch {
    return handlerAcquired ? uncertain() : denied();
  }
}

/** Real Cloudflare named RPC and SQLite DO export. Positive authority must be
 * linked by the approved deploy-specific explicit constructor, not env keys. */
export function createSharedWatchEnrollmentServing(select: Select = selectClosed) {
  class WatchEnrollmentRpc extends WorkerEntrypoint<ServingEnv> {
    async watchEnrollment(proof: unknown, action: unknown, body: unknown): Promise<Response> {
      try { return await forwardSharedWatchEnrollment(select(this.env), proof, action, body); }
      catch { return denied(); }
    }
  }
  class WatchEnrollmentDO extends DurableObject<ServingEnv> {
    override async fetch(): Promise<Response> { return closedHttp(); }
    async watchEnrollment(proof: unknown, action: unknown, body: unknown): Promise<Response> {
      try { return await runSharedWatchEnrollment(select(this.env), this.env, this.ctx, proof, action, body); }
      catch { return denied(); }
    }
  }
  return { WatchEnrollmentRpc, WatchEnrollmentDO };
}

const closed = createSharedWatchEnrollmentServing();
export class SharedWatchEnrollmentRpc extends closed.WatchEnrollmentRpc {}
export class SharedWatchEnrollmentActor extends closed.WatchEnrollmentDO {}

export default { fetch: closedHttp };

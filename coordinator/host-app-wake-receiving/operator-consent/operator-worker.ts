import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { sha256Hex } from '../../../src/crypto';
import { canonical, parseStrictJson } from '../../../src/surface-push/wire';
import type { AppEnv } from '../../../src/types';
import { exact, integer, need } from '../../host-app-wake/wire';
import { decodeResolve } from '../authorization-resolve';
import { OPERATOR_NATIVE_POLICY } from '../native-policy';
import { authorizeNativePolicy } from '../native-policy-store';
import { authenticateOperator } from '../operator-auth';
import { ReceivingStore } from '../receiving-store';
import { RequestWindow } from '../request-window';
import { RECEIVING_VERSION } from '../wire';
import { createCoreConsentReader, type OriginalConsentLookup } from './core-readback';
import { receiveOperatorConsentIntent, type AcceptedIntentJob, type ProtectedIntentScheduler } from './operator-intent';

export interface HostWakeConsentOperatorEnv extends Pick<AppEnv, 'DB' | 'DJCONNECT_RELAY_SECRET'> {
 /** Protected source assignment. An unset binding cannot publish anything. */
 readonly HOST_WAKE_CONSENT_ASSIGNMENT?: string;
 readonly HOST_WAKE_CONSENT_INTENT_ASSIGNMENT?: string;
 readonly HOST_WAKE_CONSENT_QUEUE?: DurableObjectNamespace<HostWakeConsentJobQueue>;
 readonly HOST_WAKE_CONSENT_POLICY_PREPARER?: ProtectedNativePolicyPreparer;
}

/** Independent operator, approved signed-host/installed-device selection,
 * and HMAC custody are necessary even after an intent is durably accepted. */
export interface ProtectedNativePolicyPreparer {
 prepareAuthorizedNativePolicy(job: AcceptedIntentJob): Promise<
  Pick<PrivatePolicyInvocation, 'body' | 'timestamp' | 'signature'> | null
 >;
}

export interface PrivatePolicyInvocation {
 readonly body: string;
 readonly timestamp: string;
 readonly signature: string;
 readonly lookup: OriginalConsentLookup;
 readonly acceptedIntent?: AcceptedIntentJob;
}

const API_ORIGIN = 'https://api.djconnect.dev';
const keyAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };
const assignmentFields = [
 'schema_version', 'origin', 'installation_id', 'authorization_id', 'selected_ha_origin_sha256',
 'origin_binding_sha256',
 'signed_artifact_sha256', 'signed_environment_receipt_sha256', 'original_policy_expires_at_ms',
 'operator_private_pkcs8_b64', 'operator_public_spki_b64', 'core_public_spki_b64',
] as const;

/** The historical selected HA digest is stored as opaque independent policy.
 * This separately protected commitment binds that scope to the actual origin. */
export function callbackOriginBinding(assignment: Record<string, unknown>) {
 return sha256Hex(canonical([
  'DJC-HOST-WAKE-CONSENT-CALLBACK-ORIGIN-V1', assignment.origin,
  assignment.selected_ha_origin_sha256, assignment.installation_id,
  assignment.authorization_id, assignment.signed_artifact_sha256,
  assignment.signed_environment_receipt_sha256,
 ]));
}

function encodedKey(value: unknown): Uint8Array<ArrayBuffer> {
 need(typeof value === 'string' && value.length <= 2048 &&
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value),
  'host_wake_consent_key', 503);
 const raw = atob(value);
 need(raw.length > 0 && btoa(raw) === value, 'host_wake_consent_key', 503);
 return Uint8Array.from(raw, character => character.charCodeAt(0));
}

/** The protected runner calls this only from the named API-owned RPC entry.
 * The existing HMAC checks API operator authority independently of Core. */
export async function publishPreparedNativePolicy(
 env: HostWakeConsentOperatorEnv,
 input: PrivatePolicyInvocation,
 now: () => number,
 fetcher: typeof fetch,
) {
 const selected = env.HOST_WAKE_CONSENT_ASSIGNMENT;
 const db = env.DB;
 const operatorSecret = env.DJCONNECT_RELAY_SECRET;
 const ingress = env.HOST_WAKE_CONSENT_INTENT_ASSIGNMENT;
 need(typeof selected === 'string' && selected.length > 0 && selected.length <= 8192 &&
  typeof operatorSecret === 'string' && operatorSecret.length > 0 && db,
  'host_wake_consent_assignment_required', 503);
 const assignment = parseStrictJson(selected);
 exact(assignment, assignmentFields);
 need(assignment.schema_version === 1 && typeof assignment.origin === 'string' &&
  typeof assignment.selected_ha_origin_sha256 === 'string' &&
  /^[a-f0-9]{64}$/.test(assignment.selected_ha_origin_sha256),
  'host_wake_consent_assignment_invalid', 503);
 integer(assignment.original_policy_expires_at_ms, 1);
 need(typeof input.body === 'string' && new TextEncoder().encode(input.body).length <= 8192 &&
  typeof input.timestamp === 'string' && /^[1-9][0-9]{0,15}$/.test(input.timestamp) &&
  typeof input.signature === 'string' && /^(?:sha256=)?[a-f0-9]{64}$/.test(input.signature),
  'host_wake_operator_hmac_required', 401);
 const isCurrent = () => env.HOST_WAKE_CONSENT_ASSIGNMENT === selected &&
  env.DB === db && env.DJCONNECT_RELAY_SECRET === operatorSecret &&
  env.HOST_WAKE_CONSENT_INTENT_ASSIGNMENT === ingress;
 const window = new RequestWindow(now, new AbortController().signal);
 try {
  need(assignment.origin_binding_sha256 === await window.run(() => callbackOriginBinding(assignment)),
   'host_wake_consent_origin', 503);
  const request = new Request(API_ORIGIN + OPERATOR_NATIVE_POLICY, {
   method: 'POST', body: input.body, signal: window.signal,
   headers: { 'content-type': 'application/json', 'x-djconnect-timestamp': input.timestamp,
    'x-djconnect-signature': input.signature },
  });
  // The existing operator-auth helper reads only the captured API relay
  // credential. This private runner does not receive APNs credentials.
  const policy = await window.run(() => authenticateOperator(
   request, { DJCONNECT_RELAY_SECRET: operatorSecret } as AppEnv, 'native_policy'
  ));
  need(policy.action === 'native_policy' && policy.authorization_id === assignment.authorization_id &&
   policy.scope.selected_ha_origin_sha256 === assignment.selected_ha_origin_sha256 &&
   policy.signed_host_artifact_sha256 === assignment.signed_artifact_sha256 &&
   policy.signed_environment_receipt_sha256 === assignment.signed_environment_receipt_sha256 &&
   policy.original_policy_expires_at_ms <= assignment.original_policy_expires_at_ms,
   'host_wake_consent_policy_scope', 403);
  const scope = decodeResolve({version: RECEIVING_VERSION, scope: {
   paired_subject_binding_sha256: policy.scope.paired_subject_binding_sha256,
   owner_binding: policy.scope.owner_binding,
   device_binding: policy.scope.device_binding,
   source_binding: policy.scope.source_binding,
   target: policy.scope.target, platform: policy.scope.platform,
   apns_environment: policy.scope.apns_environment, native_key_id_b64: policy.native_key_id_b64,
  }}).scope;
  const lookup = Object.freeze({ ...input.lookup });
  integer(lookup.originalDeadlineMs, 1);
  const accepted = input.acceptedIntent;
  if (ingress !== undefined || accepted !== undefined) {
   need(accepted && accepted.authorization_id === policy.authorization_id &&
    accepted.intent.installation_id === assignment.installation_id &&
    accepted.intent.handoff_id === lookup.handoffId &&
    accepted.intent.prepare_request_sha256 === lookup.prepareRequestSha256 &&
    accepted.intent.scope_sha256 === lookup.roleScopeSha256 &&
    accepted.intent.signed_artifact_sha256 === policy.signed_host_artifact_sha256 &&
    accepted.intent.signed_environment_receipt_sha256 === policy.signed_environment_receipt_sha256 &&
    Number.isSafeInteger(accepted.not_after_ms) && lookup.originalDeadlineMs <= accepted.not_after_ms,
    'host_wake_consent_intent_unavailable', 403);
  }
  need(await window.run(() => sha256Hex(canonical(scope))) === lookup.roleScopeSha256,
   'host_wake_consent_policy_scope', 403);
  const authorization = await window.run(() => new ReceivingStore(db, 256).authorization(policy.authorization_id));
  need(authorization && authorization.ha_install_id === assignment.installation_id,
   'host_wake_native_authority', 403);
  const requestHash = await window.run(() => sha256Hex(canonical(policy)));
  const [operatorSigningKey, operatorPublicKey, corePublicKey] = await window.run(() => Promise.all([
   crypto.subtle.importKey('pkcs8', encodedKey(assignment.operator_private_pkcs8_b64), keyAlgorithm, false, ['sign']),
   crypto.subtle.importKey('spki', encodedKey(assignment.operator_public_spki_b64), keyAlgorithm, false, ['verify']),
   crypto.subtle.importKey('spki', encodedKey(assignment.core_public_spki_b64), keyAlgorithm, false, ['verify']),
  ]));
  const read = await window.run(() => createCoreConsentReader({
   origin: assignment.origin as string,
   installationId: authorization.ha_install_id,
   authorizationId: policy.authorization_id,
   signedArtifactSha256: policy.signed_host_artifact_sha256,
   signedEnvironmentReceiptSha256: policy.signed_environment_receipt_sha256,
   originalPolicyExpiresAtMs: Math.min(policy.original_policy_expires_at_ms, window.expiresAt),
   operatorSigningKey, operatorPublicKey, corePublicKey, isCurrent,
  }, now, fetcher));
  return await read({
   ...lookup, originalDeadlineMs: Math.min(lookup.originalDeadlineMs, window.expiresAt),
  }, window.signal, async (proof, signal) => {
   if (accepted) {
    const intent = accepted.intent;
    need(proof.original_generation === intent.original_generation &&
     proof.original_operation_id === intent.original_operation_id &&
     proof.original_purpose_id === intent.original_purpose_id &&
     proof.original_authorize_request_sha256 === intent.original_authorize_request_sha256 &&
     proof.intent_sha256 === intent.intent_sha256 &&
     proof.handoff_expires_at_ms === intent.handoff_expires_at_ms &&
     proof.observed_at_ms >= intent.observed_at_ms,
     'host_wake_consent_intent_changed', 403);
   }
   need(policy.original_policy_expires_at_ms <= proof.original_display_expires_at_ms,
    'host_wake_consent_not_current', 403);
   const notAfter = Math.min(lookup.originalDeadlineMs, proof.handoff_expires_at_ms,
    policy.original_policy_expires_at_ms, window.expiresAt);
   const check = () => {
    const at = window.check();
    need(at >= proof.observed_at_ms && at < notAfter && !signal.aborted && isCurrent(),
     'host_wake_consent_not_current', 403);
    return at;
   };
   const result = await authorizeNativePolicy(db, policy, requestHash, window.capturedAt, check(), 256,
    {notAfter, beforePersist: check});
   check();
   return Object.freeze({native_key_ref: result.native_key_ref, outcome: result.outcome});
  });
 } finally { window.close(); }
}

export class HostWakeConsentOperator extends WorkerEntrypoint<HostWakeConsentOperatorEnv> {
 async receiveConsentIntent(request: Request) {
  const env = this.env;
  const raw = env.HOST_WAKE_CONSENT_ASSIGNMENT;
  const selected = env.HOST_WAKE_CONSENT_INTENT_ASSIGNMENT;
  const queue = env.HOST_WAKE_CONSENT_QUEUE;
  const preparer = env.HOST_WAKE_CONSENT_POLICY_PREPARER;
  try {
   need(typeof raw === 'string' && raw.length <= 8192 &&
    typeof selected === 'string' && selected.length <= 2048 && queue && preparer,
    'host_wake_consent_assignment_required', 503);
   const assignment = parseStrictJson(raw);
   exact(assignment, assignmentFields);
   const ingress = parseStrictJson(selected);
   exact(ingress, ['schema_version', 'ingress_origin', 'role_scope_sha256']);
   need(assignment.schema_version === 1 && ingress.schema_version === 1 &&
    typeof assignment.installation_id === 'string' && typeof assignment.authorization_id === 'string' &&
    typeof assignment.signed_artifact_sha256 === 'string' && typeof ingress.ingress_origin === 'string' &&
    typeof ingress.role_scope_sha256 === 'string' &&
    typeof assignment.signed_environment_receipt_sha256 === 'string',
    'host_wake_consent_assignment_invalid', 503);
   integer(assignment.original_policy_expires_at_ms, 1);
   need(assignment.origin_binding_sha256 === await callbackOriginBinding(assignment),
    'host_wake_consent_origin', 503);
   const [apiSigningKey, apiVerifyKey, coreVerifyKey] = await Promise.all([
    crypto.subtle.importKey('pkcs8', encodedKey(assignment.operator_private_pkcs8_b64), keyAlgorithm, false, ['sign']),
    crypto.subtle.importKey('spki', encodedKey(assignment.operator_public_spki_b64), keyAlgorithm, false, ['verify']),
    crypto.subtle.importKey('spki', encodedKey(assignment.core_public_spki_b64), keyAlgorithm, false, ['verify']),
   ]);
   const scheduler = queue.get(queue.idFromName(assignment.installation_id));
   return await receiveOperatorConsentIntent(request, {
    ingressOrigin: ingress.ingress_origin, installationId: assignment.installation_id,
    authorizationId: assignment.authorization_id, roleScopeSha256: ingress.role_scope_sha256,
    signedArtifactSha256: assignment.signed_artifact_sha256,
    signedEnvironmentReceiptSha256: assignment.signed_environment_receipt_sha256,
    expiresAtMs: assignment.original_policy_expires_at_ms,
    apiSigningKey, apiVerifyKey, coreVerifyKey,
    isCurrent: () => env.HOST_WAKE_CONSENT_ASSIGNMENT === raw &&
     env.HOST_WAKE_CONSENT_INTENT_ASSIGNMENT === selected &&
     env.HOST_WAKE_CONSENT_QUEUE === queue &&
     env.HOST_WAKE_CONSENT_POLICY_PREPARER === preparer,
   }, scheduler, Date.now);
  } catch {
   return new Response(null, {status: 503, headers: {'cache-control': 'no-store'}});
  }
 }
 publishNativePolicy(input: PrivatePolicyInvocation) {
  return publishPreparedNativePolicy(this.env, input, Date.now, fetch);
 }
}

export default { fetch() { return new Response(null, {status: 404, headers: {'cache-control': 'no-store'}}); } };

const jobKey = 'accepted-original';
type QueuedOriginal = Readonly<{
 deadline: number;
 generationSha256: string;
 state: 'queued' | 'dispatched';
 job?: AcceptedIntentJob;
}>;

export class HostWakeConsentJobQueue extends DurableObject<HostWakeConsentOperatorEnv>
 implements ProtectedIntentScheduler {
 private async assignmentGeneration() {
  const {HOST_WAKE_CONSENT_ASSIGNMENT: selected,
   HOST_WAKE_CONSENT_INTENT_ASSIGNMENT: intent} = this.env;
  need(typeof selected === 'string' && selected.length <= 8192 &&
   typeof intent === 'string' && intent.length <= 2048 &&
   this.env.HOST_WAKE_CONSENT_POLICY_PREPARER &&
   typeof this.env.HOST_WAKE_CONSENT_POLICY_PREPARER.prepareAuthorizedNativePolicy === 'function',
   'host_wake_consent_assignment_required', 503);
  // Persist only this generation digest, not a binding or key credential.
  return sha256Hex(canonical(['DJC-HOST-WAKE-CONSENT-QUEUE-ASSIGNMENT-V1', selected, intent]));
 }

 async acceptAndSchedule(job: AcceptedIntentJob): Promise<boolean> {
  const {HOST_WAKE_CONSENT_ASSIGNMENT: raw, HOST_WAKE_CONSENT_INTENT_ASSIGNMENT: scope,
   HOST_WAKE_CONSENT_QUEUE: queue} = this.env;
  const digest = await this.assignmentGeneration();
  const assignment = parseStrictJson(raw!);
  const ingress = parseStrictJson(scope!);
  exact(assignment, assignmentFields);
  exact(ingress, ['schema_version', 'ingress_origin', 'role_scope_sha256']);
  integer(assignment.original_policy_expires_at_ms, 1);
  const at = Date.now();
  const selected = queue && typeof assignment.installation_id === 'string' &&
   this.ctx.id.equals(queue.idFromName(assignment.installation_id)) &&
   job.intent.installation_id === assignment.installation_id &&
   job.authorization_id === assignment.authorization_id &&
   job.intent.scope_sha256 === ingress.role_scope_sha256 &&
   job.intent.signed_artifact_sha256 === assignment.signed_artifact_sha256 &&
   job.intent.signed_environment_receipt_sha256 === assignment.signed_environment_receipt_sha256 &&
   Number.isSafeInteger(job.not_after_ms) && at < job.not_after_ms &&
   job.not_after_ms <= Math.min(at + 30_000, job.intent.handoff_expires_at_ms,
    assignment.original_policy_expires_at_ms);
  if (!selected) return false;
  return this.ctx.storage.transaction(async txn => {
   const previous = await txn.get<QueuedOriginal>(jobKey);
   const now = Date.now();
   if ((previous && previous.deadline > now) || job.not_after_ms <= now) return false;
   // One original, handoff and nonce per installed scope. A different nonce
   // cannot overwrite this live slot and retries cannot double-dispatch.
   await txn.put(jobKey, {deadline: job.not_after_ms, generationSha256: digest,
    state: 'queued', job} satisfies QueuedOriginal);
   await txn.setAlarm(now);
   return true;
  });
 }

 async alarm() {
  const accepted = await this.ctx.storage.transaction(async txn => {
   const row = await txn.get<QueuedOriginal>(jobKey);
   if (!row) return undefined;
   if (Date.now() >= row.deadline) {
    await txn.delete(jobKey);
    return undefined;
   }
   await txn.setAlarm(row.deadline);
   if (row.state !== 'queued' || !row.job) return undefined;
   // Fence before prepare or egress. Alarm retries and worker restarts may
   // discard an interrupted job and may never replay an unknown effect.
   await txn.put(jobKey, {deadline: row.deadline, generationSha256: row.generationSha256,
    state: 'dispatched'} satisfies QueuedOriginal);
   return row;
  });
  if (!accepted?.job) return;
  const job = accepted.job;
  const current = async () => Date.now() < accepted.deadline &&
   await this.assignmentGeneration() === accepted.generationSha256 &&
   Date.now() < accepted.deadline;
  try {
   if (!await current()) return;
   const policy = await this.env.HOST_WAKE_CONSENT_POLICY_PREPARER!.prepareAuthorizedNativePolicy(job);
   if (!policy || !await current()) return;
   await publishPreparedNativePolicy(this.env, {...policy, acceptedIntent: job, lookup: {
    handoffId: job.intent.handoff_id, prepareRequestSha256: job.intent.prepare_request_sha256,
    roleScopeSha256: job.intent.scope_sha256, originalDeadlineMs: job.not_after_ms,
   }}, Date.now, fetch);
  } catch {
   // The already acknowledged signal is not readiness. The original Core
   // caller independently reads readiness while failed effects never retry.
  }
 }
}

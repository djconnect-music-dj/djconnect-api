import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { sha256Hex } from '../../../src/crypto';
import { canonical, parseStrictJson } from '../../../src/surface-push/wire';
import type { AppEnv } from '../../../src/types';
import { exact, integer, need } from '../../host-app-wake/wire';
import { decodeResolve } from '../authorization-resolve';
import { decodeNativePolicy, matchNativePolicy, OPERATOR_NATIVE_POLICY } from '../native-policy';
import { authorizeNativePolicy } from '../native-policy-store';
import { authenticateOperator } from '../operator-auth';
import { ReceivingStore } from '../receiving-store';
import { RequestWindow } from '../request-window';
import { decodeOperatorAuthorization, RECEIVING_VERSION } from '../wire';
import { createCoreConsentReader, type OriginalConsentLookup } from './core-readback';
import { readWakeDispatchConsent, type WakeDispatchConsentEnv, type WakeDispatchLookup } from './dispatch-readback';
import { receiveOperatorConsentIntent, protectedRoleScopeSha256, type AcceptedIntentJob, type ProtectedIntentScheduler } from './operator-intent';

export interface HostWakeConsentOperatorEnv extends Pick<AppEnv, 'DJCONNECT_RELAY_SECRET'>, WakeDispatchConsentEnv {
 /** Protected source assignment. An unset binding cannot publish anything. */
 readonly HOST_WAKE_CONSENT_ASSIGNMENT?: string;
 readonly HOST_WAKE_CONSENT_INTENT_ASSIGNMENT?: string;
 readonly HOST_WAKE_CONSENT_QUEUE?: DurableObjectNamespace<HostWakeConsentJobQueue>;
 readonly HOST_WAKE_CONSENT_POLICY_PREPARER?: ProtectedNativePolicyPreparer;
 readonly HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT?: string;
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

function parseIntentAssignment(raw: string) {
 const value = parseStrictJson(raw);
 exact(value, ['schema_version', 'ingress_origin', 'role_scope_sha256']);
 const {schema_version, ingress_origin, role_scope_sha256} = value;
 need((schema_version === 1 || schema_version === 2) &&
  typeof ingress_origin === 'string' && typeof role_scope_sha256 === 'string' &&
  /^[a-f0-9]{64}$/.test(role_scope_sha256), 'host_wake_consent_assignment_invalid', 503);
 return {origin: ingress_origin, roleSha256: role_scope_sha256, firstIPadKey: schema_version === 2};
}

export class HostWakeConsentOperator extends WorkerEntrypoint<HostWakeConsentOperatorEnv> {
 async authorizeWakeDispatch(input: WakeDispatchLookup) {
  try { return await readWakeDispatchConsent(this.env, input, Date.now, fetch); }
  catch { return null; }
 }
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
   const ingress = parseIntentAssignment(selected);
   need(assignment.schema_version === 1 &&
    typeof assignment.installation_id === 'string' && typeof assignment.authorization_id === 'string' &&
    typeof assignment.signed_artifact_sha256 === 'string' &&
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
    ingressOrigin: ingress.origin, installationId: assignment.installation_id,
    authorizationId: assignment.authorization_id, roleScopeSha256: ingress.roleSha256,
    firstIPadKey: ingress.firstIPadKey,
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
  const ingress = parseIntentAssignment(scope!);
  exact(assignment, assignmentFields);
  integer(assignment.original_policy_expires_at_ms, 1);
  const at = Date.now();
  const selected = queue && typeof assignment.installation_id === 'string' &&
   this.ctx.id.equals(queue.idFromName(assignment.installation_id)) &&
   job.intent.installation_id === assignment.installation_id &&
   job.authorization_id === assignment.authorization_id &&
   job.intent.scope_sha256 === await sha256Hex(canonical(job.intent.role_scope)) &&
   await protectedRoleScopeSha256(job.intent.role_scope, ingress.firstIPadKey) === ingress.roleSha256 &&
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

const verifiedReleaseFields = [
 'schema_version', 'kind', 'run_id', 'relay_source_sha', 'candidate_sha', 'manifest_id',
 'signed_receipt_artifact_id', 'physical_deployment_artifact_id', 'signed_artifact_sha256',
 'signed_environment_receipt_sha256', 'bundle_version', 'apns_environment', 'app_attest_environment',
] as const;
const decimal = (value: unknown) => typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value);
const utf8 = new TextEncoder();

/** Existing independent role and verified Apple release are required before
 * a scoped HMAC body is prepared. This never grants authority or writes policy. */
export async function prepareAuthorizedNativePolicy(
 env: HostWakeConsentOperatorEnv, job: AcceptedIntentJob, now: () => number, fetcher: typeof fetch,
) {
 const selected = env.HOST_WAKE_CONSENT_ASSIGNMENT;
 const ingress = env.HOST_WAKE_CONSENT_INTENT_ASSIGNMENT;
 const protectedRelease = env.HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT;
 const secret = env.DJCONNECT_RELAY_SECRET;
 const db = env.DB;
 const window = new RequestWindow(now, new AbortController().signal);
 try {
  need(db && typeof secret === 'string' && secret.length > 0 &&
   typeof selected === 'string' && selected.length <= 8192 &&
   typeof ingress === 'string' && ingress.length <= 2048 &&
   typeof protectedRelease === 'string' && protectedRelease.length <= 4096,
   'host_wake_consent_assignment_required', 503);
  const assignment = parseStrictJson(selected);
  const intake = parseIntentAssignment(ingress);
  const release = parseStrictJson(protectedRelease);
  exact(assignment, assignmentFields);
  exact(release, verifiedReleaseFields);
  const intent = job.intent;
  const releasePlatform = release.kind === 'verified_internal_iphone_host_release' ? 'ios' :
   release.kind === 'verified_internal_ipad_mini_host_release' ? 'ipados' : null;
  need(assignment.schema_version === 1 &&
   release.schema_version === 1 && releasePlatform !== null &&
   decimal(release.run_id) && decimal(release.signed_receipt_artifact_id) &&
   decimal(release.physical_deployment_artifact_id) &&
   release.signed_receipt_artifact_id !== release.physical_deployment_artifact_id &&
   [release.relay_source_sha, release.candidate_sha].every(value => typeof value === 'string' &&
    /^[a-f0-9]{40}$/.test(value)) &&
   typeof release.manifest_id === 'string' &&
   /^release-apple-internal-[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]{0,19}(?:-[a-z0-9-]+)?$/.test(release.manifest_id) &&
   decimal(release.bundle_version) && release.manifest_id.split('-')[4] === release.bundle_version &&
   release.apns_environment === 'sandbox' && release.app_attest_environment === 'development' &&
   release.signed_artifact_sha256 === assignment.signed_artifact_sha256 &&
   release.signed_environment_receipt_sha256 === assignment.signed_environment_receipt_sha256 &&
   intent.signed_artifact_sha256 === release.signed_artifact_sha256 &&
   intent.signed_environment_receipt_sha256 === release.signed_environment_receipt_sha256 &&
   intent.installation_id === assignment.installation_id && job.authorization_id === assignment.authorization_id &&
   (!intake.firstIPadKey || releasePlatform === 'ipados'),
   'host_wake_consent_release_unavailable', 503);
  const assignedExpiry = assignment.original_policy_expires_at_ms;
  integer(assignedExpiry, window.capturedAt + 1);
  integer(job.not_after_ms, window.capturedAt + 1, intent.handoff_expires_at_ms);
  const unchanged = () => env.HOST_WAKE_CONSENT_ASSIGNMENT === selected &&
   env.HOST_WAKE_CONSENT_INTENT_ASSIGNMENT === ingress &&
   env.HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT === protectedRelease &&
   env.DJCONNECT_RELAY_SECRET === secret && env.DB === db;
  need(assignment.origin_binding_sha256 === await window.run(() => callbackOriginBinding(assignment)) &&
   intent.scope_sha256 === await window.run(() => sha256Hex(canonical(intent.role_scope))) &&
   intake.roleSha256 === await window.run(() => protectedRoleScopeSha256(intent.role_scope, intake.firstIPadKey)),
   'host_wake_consent_origin', 503);

  const store = new ReceivingStore(db, 256);
  const row = await window.run(() => store.authorization(job.authorization_id));
  need(row && row.ha_install_id === intent.installation_id && row.outcome === 'authorized',
   'host_wake_native_authority', 403);
  const authority = decodeOperatorAuthorization(parseStrictJson(row.authorization_json));
  const role = intent.role_scope;
  need(authority.authorization_id === job.authorization_id &&
   authority.selected_ha_origin_sha256 === assignment.selected_ha_origin_sha256 &&
   authority.platform === releasePlatform && role.platform === releasePlatform &&
   authority.apns_environment === release.apns_environment &&
   role.target.host_bundle_id === 'dev.djconnect.ios' &&
   canonical(role.target) === canonical(authority.target) &&
   (['paired_subject_binding_sha256','owner_binding','device_binding','source_binding',
    'platform','apns_environment'] as const).every(field => role[field] === authority[field]) &&
   await window.run(() => store.isLive(authority.authorization_id, row.core_install_token_record_id, window.check())),
   'host_wake_native_authority', 403);
  const [operatorSigningKey, operatorPublicKey, corePublicKey] = await window.run(() => Promise.all([
   crypto.subtle.importKey('pkcs8', encodedKey(assignment.operator_private_pkcs8_b64), keyAlgorithm, false, ['sign']),
   crypto.subtle.importKey('spki', encodedKey(assignment.operator_public_spki_b64), keyAlgorithm, false, ['verify']),
   crypto.subtle.importKey('spki', encodedKey(assignment.core_public_spki_b64), keyAlgorithm, false, ['verify']),
  ]));
  const read = await window.run(() => createCoreConsentReader({
   origin: assignment.origin as string, installationId: row.ha_install_id,
   authorizationId: authority.authorization_id, signedArtifactSha256: intent.signed_artifact_sha256,
   signedEnvironmentReceiptSha256: intent.signed_environment_receipt_sha256,
   originalPolicyExpiresAtMs: Math.min(assignedExpiry,
    authority.original_authorization_expires_at_ms),
   operatorSigningKey, operatorPublicKey, corePublicKey, isCurrent: unchanged,
  }, now, fetcher));
  return await read({handoffId: intent.handoff_id, prepareRequestSha256: intent.prepare_request_sha256,
   roleScopeSha256: intent.scope_sha256, originalDeadlineMs: job.not_after_ms,
  }, window.signal, async (proof, signal) => {
   need(proof.original_generation === intent.original_generation &&
    proof.original_operation_id === intent.original_operation_id &&
    proof.original_purpose_id === intent.original_purpose_id &&
    proof.original_authorize_request_sha256 === intent.original_authorize_request_sha256 &&
    proof.intent_sha256 === intent.intent_sha256 &&
    proof.handoff_expires_at_ms === intent.handoff_expires_at_ms &&
    proof.observed_at_ms >= intent.observed_at_ms,
    'host_wake_consent_intent_changed', 403);
   const at = window.check();
   const expiry = Math.min(proof.original_display_expires_at_ms,
    assignedExpiry, authority.original_authorization_expires_at_ms);
   const {native_key_id_b64, ...scope} = role;
   const body = decodeNativePolicy({
    version: RECEIVING_VERSION, method: 'POST', route: OPERATOR_NATIVE_POLICY, action: 'native_policy',
    operation_id: 'intent-' + intent.handoff_id, authorization_id: authority.authorization_id,
    native_key_ref: authority.native_key_ref, native_key_id_b64,
    profile: 'host_wake_apple_properties_attestation_v3',
    app_identifier: 'ZEML4LPXH4.dev.djconnect.ios', apns_team_id: 'ZEML4LPXH4',
    app_attest_environment: release.app_attest_environment, bundle_version: release.bundle_version,
    allowed_launch_validation_categories_b64: ['AwAAAA=='],
    signed_host_artifact_sha256: intent.signed_artifact_sha256,
    signed_environment_receipt_sha256: intent.signed_environment_receipt_sha256,
    scope: {...scope, selected_ha_origin_sha256: authority.selected_ha_origin_sha256,
     identity_policy_sha256: authority.identity_policy_sha256,
     deployment_policy_sha256: authority.deployment_policy_sha256},
    original_policy_issued_at_ms: at, original_policy_expires_at_ms: expiry,
   });
   matchNativePolicy(body, authority);
   const serialized = canonical(body);
   const timestamp = String(Math.floor(at / 1000));
   const key = await window.run(() => crypto.subtle.importKey('raw', utf8.encode(secret),
    {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']), signal);
   const raw = await window.run(() => crypto.subtle.sign('HMAC', key,
    utf8.encode(timestamp + '.' + serialized)), signal);
   need(unchanged() && !signal.aborted && window.check() < Math.min(job.not_after_ms, expiry) &&
    await window.run(() => store.isLive(authority.authorization_id, row.core_install_token_record_id,
     window.check()), signal), 'host_wake_native_authority', 403);
   need(unchanged() && window.check() < Math.min(job.not_after_ms, expiry),
    'host_wake_consent_not_current', 403);
   const signature = Array.from(new Uint8Array(raw), byte => byte.toString(16).padStart(2, '0')).join('');
   return Object.freeze({body: serialized, timestamp, signature});
  });
 } finally { window.close(); }
}

export class HostWakeConsentPolicyPreparer extends WorkerEntrypoint<HostWakeConsentOperatorEnv>
 implements ProtectedNativePolicyPreparer {
 async prepareAuthorizedNativePolicy(job: AcceptedIntentJob) {
  try {
   return await prepareAuthorizedNativePolicy(this.env, job, Date.now, fetch);
  } catch {
   return null;
  }
 }
}

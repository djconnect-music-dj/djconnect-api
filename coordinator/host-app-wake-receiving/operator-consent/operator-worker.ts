import { WorkerEntrypoint } from 'cloudflare:workers';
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

export interface HostWakeConsentOperatorEnv extends Pick<AppEnv, 'DB' | 'DJCONNECT_RELAY_SECRET'> {
 /** Protected source assignment. An unset binding cannot publish anything. */
 readonly HOST_WAKE_CONSENT_ASSIGNMENT?: string;
}

export interface PrivatePolicyInvocation {
 readonly body: string;
 readonly timestamp: string;
 readonly signature: string;
 readonly lookup: OriginalConsentLookup;
}

const API_ORIGIN = 'https://api.djconnect.dev';
const keyAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };
const assignmentFields = [
 'schema_version', 'origin', 'installation_id', 'authorization_id', 'selected_ha_origin_sha256',
 'signed_artifact_sha256', 'signed_environment_receipt_sha256', 'original_policy_expires_at_ms',
 'operator_private_pkcs8_b64', 'operator_public_spki_b64', 'core_public_spki_b64',
] as const;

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
  env.DB === db && env.DJCONNECT_RELAY_SECRET === operatorSecret;
 const window = new RequestWindow(now, new AbortController().signal);
 try {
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
 publishNativePolicy(input: PrivatePolicyInvocation) {
  return publishPreparedNativePolicy(this.env, input, Date.now, fetch);
 }
}

export default { fetch() { return new Response(null, {status: 404, headers: {'cache-control': 'no-store'}}); } };

import { base64Url, sha256Hex } from '../../../src/crypto';
import { canonical } from '../../../src/surface-push/wire';
import { exact, id, integer, need, WakeError } from '../../host-app-wake/wire';
import { decodeResolve, type RoleScope } from '../authorization-resolve';
import { readBoundedPrivateBody } from '../private-intake';
import { RequestWindow } from '../request-window';
import { RECEIVING_VERSION } from '../wire';
import {
 CONSENT_AUDIENCE, CONSENT_VERSION, REQUEST_SIGNATURE, RESPONSE_SIGNATURE,
 decodeConsentSignature,
} from './core-readback';

export const INTENT_PATH = '/v1/push/host-app-wake/operator/consent-intents';
export const INTENT_DOMAIN = 'DJC-HOST-WAKE-CONSENT-INTENT-V1\n';
export const INTENT_ACK_DOMAIN = 'DJC-HOST-WAKE-CONSENT-INTENT-ACK-V1\n';

const fields = [
 'version', 'audience', 'installation_id', 'handoff_id', 'prepare_request_sha256',
 'scope_sha256', 'signed_artifact_sha256', 'signed_environment_receipt_sha256',
 'original_generation', 'original_operation_id', 'original_purpose_id',
 'original_authorize_request_sha256', 'intent_sha256', 'handoff_expires_at_ms',
 'observed_at_ms', 'role_scope', 'nonce',
] as const;
const hashes = [
 'prepare_request_sha256', 'scope_sha256', 'signed_artifact_sha256',
 'signed_environment_receipt_sha256', 'original_authorize_request_sha256', 'intent_sha256',
] as const;
const uuids = ['handoff_id', 'original_generation', 'original_operation_id', 'original_purpose_id'] as const;
const encode = new TextEncoder();
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const ecdsa = { name: 'ECDSA', hash: 'SHA-256' };
const isHash = (value: unknown) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isUuid = (value: unknown) => typeof value === 'string' &&
 /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);

export type ConsentIntent = Readonly<{
 version: typeof CONSENT_VERSION;
 audience: typeof CONSENT_AUDIENCE;
 installation_id: string;
 handoff_expires_at_ms: number;
 observed_at_ms: number;
 role_scope: Readonly<RoleScope>;
 nonce: string;
} & Record<typeof hashes[number] | typeof uuids[number], string>>;

export interface ProtectedIntentAssignment {
 readonly ingressOrigin: string;
 readonly installationId: string;
 readonly authorizationId: string;
 readonly roleScopeSha256: string;
 readonly firstIPadKey?: boolean;
 readonly signedArtifactSha256: string;
 readonly signedEnvironmentReceiptSha256: string;
 readonly expiresAtMs: number;
 readonly coreVerifyKey: CryptoKey;
 readonly apiSigningKey: CryptoKey;
 readonly apiVerifyKey: CryptoKey;
 readonly isCurrent: () => boolean;
}

export interface AcceptedIntentJob {
 readonly authorization_id: string;
 readonly intent_request_sha256: string;
 readonly intent: ConsentIntent;
 readonly not_after_ms: number;
}

export interface ProtectedIntentScheduler {
 /** Atomically consumes an installation/handoff and nonce, and schedules at
  * most one bounded existing-operator job. Replays always reject. The job
  * owns its authorization and starts independent Core reads before effects. */
 acceptAndSchedule(job: AcceptedIntentJob): Promise<boolean>;
}

function decodeIntent(value: unknown): ConsentIntent {
 exact(value, fields);
 need(value.version === CONSENT_VERSION && value.audience === CONSENT_AUDIENCE &&
  hashes.every(key => isHash(value[key])) && uuids.every(key => isUuid(value[key])));
 id(value.installation_id);
 integer(value.observed_at_ms, 1);
 integer(value.handoff_expires_at_ms, (value.observed_at_ms as number) + 1);
 need(typeof value.nonce === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value.nonce));
 const nonce = Uint8Array.from(atob(value.nonce.replaceAll('-', '+').replaceAll('_', '/') + '='),
  character => character.charCodeAt(0));
 need(nonce.length === 32 && base64Url(nonce.buffer) === value.nonce);
 const role_scope = decodeResolve({version: RECEIVING_VERSION, scope: value.role_scope}).scope;
 return Object.freeze({...value, role_scope}) as ConsentIntent;
}

export function protectedRoleScopeSha256(scope: Readonly<RoleScope>, firstIPadKey: boolean): Promise<string> {
 if (!firstIPadKey) return sha256Hex(canonical(scope));
 need(scope.platform === 'ipados' && scope.apns_environment === 'sandbox',
  'host_wake_consent_intent_unavailable', 403);
 // Protected custody can approve the fixed owner scope before App Attest
 // generates its first key. The signed original never omits the key.
 const {native_key_id_b64: _originalKey, ...authorizedRole} = scope;
 return sha256Hex(canonical(['DJC-HOST-WAKE-IPAD-FIRST-KEY-ROLE-V1', authorizedRole]));
}

export async function receiveOperatorConsentIntent(
 request: Request,
 binding: ProtectedIntentAssignment,
 scheduler: ProtectedIntentScheduler,
 now: () => number,
): Promise<Response> {
 const window = new RequestWindow(now, request.signal);
 try {
  const assignment = Object.freeze({...binding});
  const route = new URL(request.url);
  need(request.method === 'POST' && route.protocol === 'https:' &&
   route.origin === assignment.ingressOrigin && request.url === route.origin + INTENT_PATH,
   'host_wake_receiving_route', 404);
  need(!['authorization','cookie','origin','x-djconnect-device-id','x-djconnect-client-type']
   .some(header => request.headers.has(header)), 'host_wake_server_transport', 403);
  id(assignment.installationId);
  id(assignment.authorizationId);
  integer(assignment.expiresAtMs, window.capturedAt + 1);
  need(isHash(assignment.roleScopeSha256) && isHash(assignment.signedArtifactSha256) &&
   isHash(assignment.signedEnvironmentReceiptSha256) &&
   typeof scheduler?.acceptAndSchedule === 'function' && assignment.isCurrent(),
   'host_wake_consent_assignment_required', 503);
  const proof = decodeConsentSignature(request.headers.get(RESPONSE_SIGNATURE));
  const {value, raw} = await readBoundedPrivateBody(request, window);
  const intent = decodeIntent(value);
  const body = utf8.decode(raw);
  need(body === canonical(intent), 'host_wake_consent_intent_invalid', 403);
  need(await window.run(() => crypto.subtle.verify(ecdsa, assignment.coreVerifyKey, proof,
   encode.encode(INTENT_DOMAIN + body))), 'host_wake_consent_signature', 403);
  const [scopeHash, protectedScopeHash, requestHash] = await window.run(() => Promise.all([
   sha256Hex(canonical(intent.role_scope)),
   protectedRoleScopeSha256(intent.role_scope, assignment.firstIPadKey === true),
   sha256Hex(body),
  ]));
  const deadline = Math.min(intent.handoff_expires_at_ms, assignment.expiresAtMs, window.expiresAt);
  const at = window.check();
  need(at >= intent.observed_at_ms && at < deadline &&
   intent.handoff_expires_at_ms - intent.observed_at_ms <= 30_000 &&
   intent.installation_id === assignment.installationId &&
   scopeHash === intent.scope_sha256 && protectedScopeHash === assignment.roleScopeSha256 &&
   intent.signed_artifact_sha256 === assignment.signedArtifactSha256 &&
   intent.signed_environment_receipt_sha256 === assignment.signedEnvironmentReceiptSha256 &&
   assignment.isCurrent(), 'host_wake_consent_intent_unavailable', 403);

  const ack = canonical({
   version: CONSENT_VERSION, audience: CONSENT_AUDIENCE, intent_request_sha256: requestHash,
   nonce: intent.nonce, handoff_id: intent.handoff_id, authorization_id: assignment.authorizationId,
   accepted_at_ms: at,
  });
  const signable = encode.encode(INTENT_ACK_DOMAIN + ack);
  const signature = await window.run(() => crypto.subtle.sign(ecdsa, assignment.apiSigningKey, signable));
  // Check real key separation by proving the API signature is valid only for
  // the independently selected API verification key, never for the Core key.
  const [apiValid, coreValid] = await window.run(() => Promise.all([
   crypto.subtle.verify(ecdsa, assignment.apiVerifyKey, signature, signable),
   crypto.subtle.verify(ecdsa, assignment.coreVerifyKey, signature, signable),
  ]));
  need(apiValid && !coreValid && window.check() < deadline && assignment.isCurrent(),
   'host_wake_consent_intent_unavailable', 403);
  // The job port performs its own one-time/deadline transaction. A successful
  // enqueue is only acknowledgement of the signal, never proof of readiness.
  const enabled = await window.run(() => scheduler.acceptAndSchedule(Object.freeze({
   authorization_id: assignment.authorizationId, intent_request_sha256: requestHash,
   intent, not_after_ms: deadline,
  })));
  need(enabled, 'host_wake_consent_intent_consumed', 409);
  need(window.check() < deadline && assignment.isCurrent(),
   'host_wake_consent_intent_unavailable', 403);
  return new Response(ack, {status: 202, headers: {
   'content-type': 'application/json', 'cache-control': 'no-store',
   [REQUEST_SIGNATURE]: base64Url(signature),
  }});
 } catch (error) {
  return new Response(null, {status: error instanceof WakeError ? error.status : 503,
   headers: {'cache-control': 'no-store'}});
 } finally {
  window.close();
 }
}

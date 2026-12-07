/** API custodian client. No public mount or default origin/credential. */
import { base64Url, sha256Hex } from '../../../src/crypto';
import { canonical, parseStrictJson } from '../../../src/surface-push/wire';
import { exact, id, integer, need } from '../../host-app-wake/wire';
import { RequestWindow } from '../request-window';

export const CONSENT_VERSION = 'djc-host-wake-operator-consent/1';
export const CONSENT_AUDIENCE = 'djconnect-host-wake-operator';
export const CONSENT_PATH = '/api/djconnect/v1/host-wake/operator/consent';
export const REQUEST_SIGNATURE = 'x-djconnect-operator-consent-signature';
export const RESPONSE_SIGNATURE = 'x-djconnect-core-consent-signature';
export const REQUEST_DOMAIN = 'DJC-HOST-WAKE-CONSENT-REQUEST-V1\n';
export const RESPONSE_DOMAIN = 'DJC-HOST-WAKE-CONSENT-RESPONSE-V1\n';

const MAX_REPLY = 4096;
const encode = new TextEncoder();
const hash = (value: unknown) => need(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value));
const uuid = (value: unknown) => need(typeof value === 'string' &&
 /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value));

export interface ProtectedCoreConsentBinding {
 readonly origin: string;
 readonly installationId: string;
 readonly authorizationId: string;
 readonly signedArtifactSha256: string;
 readonly signedEnvironmentReceiptSha256: string;
 readonly originalPolicyExpiresAtMs: number;
 readonly operatorSigningKey: CryptoKey;
 readonly operatorPublicKey: CryptoKey;
 readonly corePublicKey: CryptoKey;
 /** Existing selected owner/config generation. Missing or changed must return false. */
 readonly isCurrent: () => boolean;
}

export interface OriginalConsentLookup {
 readonly handoffId: string;
 readonly prepareRequestSha256: string;
 readonly roleScopeSha256: string;
 readonly originalDeadlineMs: number;
}

export interface CoreConsentWitness {
 readonly version: typeof CONSENT_VERSION;
 readonly audience: typeof CONSENT_AUDIENCE;
 readonly installation_id: string;
 readonly authorization_id: string;
 readonly handoff_id: string;
 readonly request_sha256: string;
 readonly nonce: string;
 readonly original_generation: string;
 readonly original_operation_id: string;
 readonly original_purpose_id: string;
 readonly original_authorize_request_sha256: string;
 readonly prepare_request_sha256: string;
 readonly scope_sha256: string;
 readonly intent_sha256: string;
 readonly signed_artifact_sha256: string;
 readonly signed_environment_receipt_sha256: string;
 readonly original_display_expires_at_ms: number;
 readonly handoff_expires_at_ms: number;
 readonly observed_at_ms: number;
}

const responseFields = [
 'version', 'audience', 'installation_id', 'authorization_id', 'handoff_id',
 'request_sha256', 'nonce', 'original_generation', 'original_operation_id',
 'original_purpose_id', 'original_authorize_request_sha256', 'prepare_request_sha256',
 'scope_sha256', 'intent_sha256', 'signed_artifact_sha256',
 'signed_environment_receipt_sha256', 'original_display_expires_at_ms',
 'handoff_expires_at_ms', 'observed_at_ms',
] as const;

const requestScopeFields = [
 'version', 'audience', 'installation_id', 'authorization_id', 'handoff_id',
 'prepare_request_sha256', 'scope_sha256', 'signed_artifact_sha256',
 'signed_environment_receipt_sha256', 'nonce',
] as const;

const signatureAlgorithm = { name: 'ECDSA', hash: 'SHA-256' };

export function checkedOrigin(value: string): string {
 const url = new URL(value);
 need(url.origin === value && url.protocol === 'https:' &&
  /^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$/.test(url.hostname) &&
  /[a-z]/.test(url.hostname), 'host_wake_consent_origin', 503);
 return url.origin;
}

export function checkKey(key: CryptoKey, type: 'private' | 'public', use: 'sign' | 'verify') {
 need(key?.type === type && key.algorithm.name === 'ECDSA' &&
    (key.algorithm as typeof key.algorithm & { namedCurve?: string }).namedCurve === 'P-256' &&
    key.usages.length === 1 && key.usages[0] === use &&
    (type === 'public' || !key.extractable), 'host_wake_consent_key', 503);
}

export function decodeConsentSignature(value: string | null): Uint8Array<ArrayBuffer> {
 need(typeof value === 'string' && /^[A-Za-z0-9_-]{86}$/.test(value),
  'host_wake_consent_signature', 403);
 const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/') + '=='),
  character => character.charCodeAt(0));
 need(bytes.byteLength === 64 && base64Url(bytes.buffer) === value, 'host_wake_consent_signature', 403);
 return bytes;
}

export async function replyText(response: Response, window: RequestWindow, bound: AbortSignal): Promise<string> {
 need(response.status === 200 && !response.redirected &&
  response.headers.get('content-type')?.trim().toLowerCase() === 'application/json' &&
  !response.headers.has('content-encoding') && !response.headers.has('set-cookie') &&
  response.headers.get('cache-control')?.toLowerCase().split(',').some(value => value.trim() === 'no-store'),
  'host_wake_consent_unavailable', 503);
 const reader = response.body?.getReader();
 need(reader, 'host_wake_consent_unavailable', 503);
 const bytes = new Uint8Array(MAX_REPLY);
 let size = 0;
 try {
  for (;;) {
   const part = await window.run(() => reader.read(), bound);
   if (part.done) break;
   need(size + part.value.byteLength <= MAX_REPLY, 'host_wake_consent_size', 413);
   bytes.set(part.value, size);
   size += part.value.byteLength;
  }
 } catch (error) {
  void reader.cancel().catch(() => undefined);
  throw error;
 }
 return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, size));
}

function witness(text: string): Readonly<CoreConsentWitness> {
 const value = parseStrictJson(text);
 exact(value, responseFields);
 need(canonical(value) === text, 'host_wake_consent_noncanonical', 403);
 uuid(value.original_generation);
 uuid(value.original_operation_id);
 uuid(value.original_purpose_id);
 hash(value.original_authorize_request_sha256);
 hash(value.intent_sha256);
 integer(value.observed_at_ms);
 integer(value.original_display_expires_at_ms);
 integer(value.handoff_expires_at_ms);
 return Object.freeze(value) as unknown as Readonly<CoreConsentWitness>;
}

/** Prepare an API-owned reader using independently selected custody ports.
 * Every challenge is created and spent in the same private invocation.
 * A trust assignment is not device or operator authorization by itself. */
export async function createCoreConsentReader(
 binding: ProtectedCoreConsentBinding,
 now: () => number,
 fetcher: typeof fetch,
) {
 const selected = Object.freeze({ ...binding });
 const origin = checkedOrigin(selected.origin);
 id(selected.installationId);
 id(selected.authorizationId);
 hash(selected.signedArtifactSha256);
 hash(selected.signedEnvironmentReceiptSha256);
 integer(selected.originalPolicyExpiresAtMs, 1);
 need(typeof now === 'function' && typeof fetcher === 'function' &&
  typeof selected.isCurrent === 'function' && selected.isCurrent() === true,
  'host_wake_consent_unavailable', 503);
 checkKey(selected.operatorSigningKey, 'private', 'sign');
 checkKey(selected.operatorPublicKey, 'public', 'verify');
 checkKey(selected.corePublicKey, 'public', 'verify');
 const check = encode.encode('DJC-HOST-WAKE-CONSENT-KEY-CHECK-V1\n');
 const signature = await crypto.subtle.sign(signatureAlgorithm, selected.operatorSigningKey, check);
 need(await crypto.subtle.verify(signatureAlgorithm, selected.operatorPublicKey, signature, check) &&
  !await crypto.subtle.verify(signatureAlgorithm, selected.corePublicKey, signature, check),
  'host_wake_consent_distinct_keys', 503);

 function checkCurrent(window: RequestWindow, deadline: number): number {
  const at = window.check();
  need(at < deadline && selected.isCurrent() === true, 'host_wake_consent_not_current', 403);
  return at;
 }

 async function read(lookup: OriginalConsentLookup, window: RequestWindow) {
  const deadline = Math.min(lookup.originalDeadlineMs, selected.originalPolicyExpiresAtMs, window.expiresAt);
  const at = checkCurrent(window, deadline);
  const bound = AbortSignal.any([window.signal, AbortSignal.timeout(deadline - at)]);
  const nonce = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const request = Object.freeze({
   version: CONSENT_VERSION, audience: CONSENT_AUDIENCE,
   installation_id: selected.installationId, authorization_id: selected.authorizationId,
   handoff_id: lookup.handoffId, prepare_request_sha256: lookup.prepareRequestSha256,
   scope_sha256: lookup.roleScopeSha256, signed_artifact_sha256: selected.signedArtifactSha256,
   signed_environment_receipt_sha256: selected.signedEnvironmentReceiptSha256,
   nonce, issued_at_ms: at, expires_at_ms: deadline,
  });
  const body = canonical(request);
  const requestHash = await window.run(() => sha256Hex(body), bound);
  const signature = await window.run(() => crypto.subtle.sign(
   signatureAlgorithm, selected.operatorSigningKey, encode.encode(REQUEST_DOMAIN + body)
  ), bound);
  checkCurrent(window, deadline);

  // The generated nonce is never accepted from a caller or re-used on error.
  const response = await window.run(() => fetcher(origin + CONSENT_PATH, {
   method: 'POST', redirect: 'manual', cache: 'no-store',
   signal: bound, body,
   headers: { 'content-type': 'application/json', [REQUEST_SIGNATURE]: base64Url(signature) },
  }), bound);
  const proofSignature = decodeConsentSignature(response.headers.get(RESPONSE_SIGNATURE));
  const text = await replyText(response, window, bound);
  need(await window.run(() => crypto.subtle.verify(
   signatureAlgorithm, selected.corePublicKey, proofSignature, encode.encode(RESPONSE_DOMAIN + text)
  ), bound), 'host_wake_consent_signature', 403);
  const proof = witness(text);
  const after = checkCurrent(window, deadline);
  need(requestScopeFields.every(field => proof[field] === request[field]) && proof.request_sha256 === requestHash,
   'host_wake_consent_binding', 403);
  need(at <= proof.observed_at_ms && proof.observed_at_ms <= after &&
   after < proof.handoff_expires_at_ms && proof.handoff_expires_at_ms <= proof.original_display_expires_at_ms,
   'host_wake_consent_not_current', 403);
  return proof;
 }

 /** An operator must not use a read result from an earlier invocation. Obtain
  * two independent challenges in this original window and begin the protected
  * effect synchronously after the last check. This does not sign or publish an
  * operator policy by itself and cannot undo an effect already dispatched. */
 return async function withLiveOriginal<T>(
  lookup: OriginalConsentLookup,
  signal: AbortSignal,
  effect: (witness: Readonly<CoreConsentWitness>, signal: AbortSignal) => Promise<T>,
 ): Promise<T> {
  const original = Object.freeze({ ...lookup });
  uuid(original.handoffId);
  hash(original.prepareRequestSha256);
  hash(original.roleScopeSha256);
  integer(original.originalDeadlineMs, 1);
  need(typeof effect === 'function');
  const window = new RequestWindow(now, signal);
  try {
   const first = await read(original, window);
   const second = await read({ ...original, originalDeadlineMs: Math.min(
    original.originalDeadlineMs, first.handoff_expires_at_ms
   ) }, window);
   need(first.original_generation === second.original_generation &&
    first.original_operation_id === second.original_operation_id &&
    first.original_purpose_id === second.original_purpose_id &&
    first.original_authorize_request_sha256 === second.original_authorize_request_sha256 &&
    first.intent_sha256 === second.intent_sha256 &&
    first.original_display_expires_at_ms === second.original_display_expires_at_ms &&
    first.handoff_expires_at_ms === second.handoff_expires_at_ms &&
    first.observed_at_ms <= second.observed_at_ms, 'host_wake_consent_changed', 403);
   const deadline = Math.min(original.originalDeadlineMs, selected.originalPolicyExpiresAtMs,
    second.handoff_expires_at_ms, window.expiresAt);
   const enteredAt = checkCurrent(window, deadline);
   const bound = AbortSignal.any([window.signal, AbortSignal.timeout(deadline - enteredAt)]);
   const result = await window.run(() => {
    checkCurrent(window, deadline);
    return effect(second, bound);
   }, bound);
   checkCurrent(window, deadline);
   return result;
  } finally { window.close(); }
 };
}

import { base64Url, sha256Hex } from '../../../src/crypto';
import { canonical, parseStrictJson } from '../../../src/surface-push/wire';
import { exact, id, integer, need } from '../../host-app-wake/wire';
import { ReceivingStore } from '../receiving-store';
import { RequestWindow } from '../request-window';
import { decodeNativeOriginal, decodeOperatorAuthorization } from '../wire';
import { CONSENT_AUDIENCE, REQUEST_SIGNATURE, RESPONSE_SIGNATURE, checkKey, checkedOrigin,
 decodeConsentSignature, replyText } from './core-readback';

export const DISPATCH_VERSION = 'djc-host-wake-dispatch-consent/1';
export const DISPATCH_PATH = '/api/djconnect/v1/host-wake/operator/dispatch-consent';
export const DISPATCH_REQUEST_DOMAIN = 'DJC-HOST-WAKE-DISPATCH-CONSENT-REQUEST-V1\n';
export const DISPATCH_RESPONSE_DOMAIN = 'DJC-HOST-WAKE-DISPATCH-CONSENT-RESPONSE-V1\n';
const MAX_WITNESS_MS = 2500;
const MAX_CLOCK_SKEW_MS = 1000;
const encoder = new TextEncoder();
const signingAlgorithm = { name: 'ECDSA', hash: 'SHA-256' };
const keyAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };
const fields = [
 'installation_id', 'authorization_id', 'core_purpose_id', 'original_sha256',
 'operation_id', 'wake_request_sha256', 'expires_at_ms',
] as const;

export interface WakeDispatchLookup {
 readonly installation_id: string;
 readonly authorization_id: string;
 readonly core_purpose_id: string;
 readonly original_sha256: string;
 readonly operation_id: string;
 readonly wake_request_sha256: string;
 readonly expires_at_ms: number;
}

export interface WakeDispatchConsentPort {
 authorizeWakeDispatch(input: WakeDispatchLookup): Promise<{current_until_ms: number} | null>;
}

export interface WakeDispatchConsentEnv {
 readonly DB: D1Database;
 /** Deployment-owned origin and distinct signing keys; no native build choice. */
 readonly HOST_WAKE_DISPATCH_CONSENT_ASSIGNMENT?: string;
}

function decodeLookup(input: unknown): WakeDispatchLookup {
 exact(input, fields);
 for (const field of ['installation_id','authorization_id','core_purpose_id','operation_id'] as const) id(input[field]);
 for (const field of ['original_sha256','wake_request_sha256'] as const)
  need(typeof input[field] === 'string' && /^[a-f0-9]{64}$/.test(input[field]));
 integer(input.expires_at_ms, 1);
 return Object.freeze({...input}) as unknown as WakeDispatchLookup;
}

function der(value: unknown): Uint8Array<ArrayBuffer> {
 need(typeof value === 'string' && value.length <= 2048);
 const decoded = atob(value);
 need(decoded.length > 0 && btoa(decoded) === value);
 return Uint8Array.from(decoded, character => character.charCodeAt(0));
}

/** A named service invokes it only for an exact, previously authorized and reserved wake.
 * D1 lease state, protected custody and a fresh signed remote owner check are independent. */
export async function readWakeDispatchConsent(env: WakeDispatchConsentEnv, input: unknown,
 now: () => number, fetcher: typeof fetch): Promise<{current_until_ms: number}> {
 const lookup = decodeLookup(input);
 const assignmentValue = env.HOST_WAKE_DISPATCH_CONSENT_ASSIGNMENT;
 const db = env.DB;
 need(typeof assignmentValue === 'string' && assignmentValue.length <= 8192 && db,
  'host_wake_dispatch_consent_unavailable', 503);
 const assignment = parseStrictJson(assignmentValue);
 exact(assignment, ['schema_version','origin','installation_id','selected_ha_origin_sha256','origin_binding_sha256',
  'operator_private_pkcs8_b64','operator_public_spki_b64','core_public_spki_b64']);
 need(assignment.schema_version === 1 && assignment.installation_id === lookup.installation_id &&
  typeof assignment.origin === 'string', 'host_wake_dispatch_consent_unavailable', 503);
 const origin = checkedOrigin(assignment.origin);
 const admittedAt = now();
 integer(admittedAt);
 const deadline = Math.min(lookup.expires_at_ms, admittedAt + MAX_WITNESS_MS);
 need(admittedAt < deadline, 'host_wake_dispatch_consent_expired', 409);
 const window = new RequestWindow(now, AbortSignal.timeout(deadline - admittedAt), admittedAt);
 const check = () => {
  const at = window.check();
  need(at < deadline && env.DB === db && env.HOST_WAKE_DISPATCH_CONSENT_ASSIGNMENT === assignmentValue,
   'host_wake_dispatch_consent_expired', 409);
  return at;
 };
 try {
  const originHash = await window.run(() => sha256Hex(canonical([
   'DJC-HOST-WAKE-DISPATCH-CALLBACK-ORIGIN-V1', origin, lookup.installation_id,
   assignment.selected_ha_origin_sha256,
  ])));
  need(originHash === assignment.origin_binding_sha256, 'host_wake_dispatch_consent_unavailable', 503);
  const store = new ReceivingStore(db, 256);
  const readCurrent = async () => {
   const [auth, issuer] = await window.run(() => Promise.all([
    store.authorization(lookup.authorization_id), store.issuer(lookup.authorization_id, lookup.core_purpose_id),
   ]));
   need(auth && auth.ha_install_id === lookup.installation_id && issuer?.outcome === 'issued' &&
    issuer.expires_at > check(), 'host_wake_dispatch_consent_not_current', 403);
   const role = decodeOperatorAuthorization(JSON.parse(auth.authorization_json));
   const original = decodeNativeOriginal(JSON.parse(issuer.original_json));
   const intent = await window.run(() => store.intent(lookup.authorization_id, lookup.core_purpose_id,
    issuer.issuer_operation_id, 'target/wake/' + lookup.operation_id));
   need(role.selected_ha_origin_sha256 === assignment.selected_ha_origin_sha256 &&
    original.selected_ha_origin_sha256 === role.selected_ha_origin_sha256 &&
    issuer.original_json === canonical(original) &&
    await window.run(() => sha256Hex(issuer.original_json)) === lookup.original_sha256 &&
    intent?.outcome === 'reserved' && intent.request_hash === lookup.wake_request_sha256 &&
    intent.expires_at >= lookup.expires_at_ms &&
    await window.run(() => store.isLive(lookup.authorization_id, auth.core_install_token_record_id, check())),
   'host_wake_dispatch_consent_not_current', 403);
   return Math.min(auth.expires_at, issuer.expires_at, original.original_display_expires_at_ms);
  };
  const originalDeadline = await readCurrent();
  const [operator, operatorPublic, core] = await window.run(() => Promise.all([
   crypto.subtle.importKey('pkcs8', der(assignment.operator_private_pkcs8_b64), keyAlgorithm, false, ['sign']),
   crypto.subtle.importKey('spki', der(assignment.operator_public_spki_b64), keyAlgorithm, false, ['verify']),
   crypto.subtle.importKey('spki', der(assignment.core_public_spki_b64), keyAlgorithm, false, ['verify']),
  ]));
  checkKey(operator, 'private', 'sign');
  checkKey(operatorPublic, 'public', 'verify');
  checkKey(core, 'public', 'verify');
  const challenge = Object.freeze({ ...lookup, version: DISPATCH_VERSION, audience: CONSENT_AUDIENCE,
   nonce: base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer), issued_at_ms: check(),
   expires_at_ms: Math.min(deadline, originalDeadline) });
  need(challenge.issued_at_ms < challenge.expires_at_ms, 'host_wake_dispatch_consent_expired', 409);
  const body = canonical(challenge);
  const signedBytes = encoder.encode(DISPATCH_REQUEST_DOMAIN + body);
  const signature = await window.run(() => crypto.subtle.sign(signingAlgorithm, operator, signedBytes));
  need(await window.run(() => crypto.subtle.verify(signingAlgorithm, operatorPublic, signature, signedBytes)) &&
   !await window.run(() => crypto.subtle.verify(signingAlgorithm, core, signature, signedBytes)),
  'host_wake_consent_distinct_keys', 503);
  check();
  const response = await window.run(() => fetcher(origin + DISPATCH_PATH, {
   method: 'POST', redirect: 'manual', cache: 'no-store', signal: window.signal, body,
   headers: {'content-type': 'application/json', [REQUEST_SIGNATURE]: base64Url(signature)},
  }));
  const proofSignature = decodeConsentSignature(response.headers.get(RESPONSE_SIGNATURE));
  const text = await replyText(response, window, window.signal);
  const proof = parseStrictJson(text);
  exact(proof, [...Object.keys(challenge), 'request_sha256', 'observed_at_ms', 'current_until_ms']);
  integer(proof.observed_at_ms);
  integer(proof.current_until_ms);
  need(canonical(proof) === text && Object.entries(challenge).every(([key, value]) => proof[key] === value) &&
   proof.request_sha256 === await window.run(() => sha256Hex(body)) &&
   await window.run(() => crypto.subtle.verify(signingAlgorithm, core, proofSignature,
    encoder.encode(DISPATCH_RESPONSE_DOMAIN + text))), 'host_wake_dispatch_consent_proof', 403);
  const currentDeadline = await readCurrent();
  const received = check();
  need(currentDeadline === originalDeadline && proof.observed_at_ms >= challenge.issued_at_ms - MAX_CLOCK_SKEW_MS &&
   proof.observed_at_ms <= received + MAX_CLOCK_SKEW_MS && proof.observed_at_ms < proof.current_until_ms &&
   received < proof.current_until_ms && proof.current_until_ms <= challenge.expires_at_ms,
   'host_wake_dispatch_consent_not_current', 403);
  return Object.freeze({ current_until_ms: proof.current_until_ms });
 } finally {
  window.close();
 }
}

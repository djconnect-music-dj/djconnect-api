import { describe, expect, it, vi } from 'vitest';
import { base64Url, sha256Hex } from '../../../src/crypto';
import { canonical } from '../../../src/surface-push/wire';
import {
 CONSENT_PATH, createCoreConsentReader, REQUEST_DOMAIN, REQUEST_SIGNATURE,
 RESPONSE_DOMAIN, RESPONSE_SIGNATURE,
 type OriginalConsentLookup, type ProtectedCoreConsentBinding,
} from '../operator-consent/core-readback';

const encoder = new TextEncoder();
const algorithm = { name: 'ECDSA', hash: 'SHA-256' };
const hex = (digit: string) => digit.repeat(64);
const uuid = (digit: string) => `${digit.repeat(8)}-${digit.repeat(4)}-4444-8444-${digit.repeat(12)}`;
const at = 1_800_000_000_000;

interface Fixture {
 wire?: (reply: Record<string, unknown>, attempt: number) => void;
 replay?: boolean;
 wrongKey?: boolean;
 revokeAfterReply?: boolean;
 dropFirst?: boolean;
 endDuringRead?: boolean;
}

async function setup(options: Fixture = {}) {
 const makeKey = () => crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']
 ) as Promise<CryptoKeyPair>;
 const operator = await makeKey();
 const core = await makeKey();
 let current = true;
 let runtimeAt = at;
 const requests: Record<string, unknown>[] = [];
 const sent: { body: string; signature: string }[] = [];
 let retained: Response | undefined;

 const binding: ProtectedCoreConsentBinding = {
  origin: 'https://known-ha.example.test', installationId: 'approved-installation',
  authorizationId: 'approved-authorization', signedArtifactSha256: hex('a'),
  signedEnvironmentReceiptSha256: hex('b'), originalPolicyExpiresAtMs: at + 10_000,
  operatorSigningKey: operator.privateKey, operatorPublicKey: operator.publicKey,
  corePublicKey: core.publicKey, isCurrent: () => current,
 };
 const lookup: OriginalConsentLookup = {
  handoffId: uuid('1'), prepareRequestSha256: hex('c'),
  roleScopeSha256: hex('d'), originalDeadlineMs: at + 5000,
 };
 const fetcher = vi.fn(async (url: string, init?: RequestInit) => {
  expect(url).toBe(binding.origin + CONSENT_PATH);
  expect(init?.method).toBe('POST');
  expect(init?.redirect).toBe('manual');
  expect(init?.cache).toBe('no-store');
  const headers = new Headers(init?.headers);
  expect(headers.has('cookie')).toBe(false);
  expect(headers.has('authorization')).toBe(false);
  const proof = headers.get(REQUEST_SIGNATURE)!;
  const signature = Uint8Array.from(atob(proof.replaceAll('-', '+').replaceAll('_', '/') + '=='),
   letter => letter.charCodeAt(0));
  const body = init?.body as string;
  expect(await crypto.subtle.verify(algorithm, operator.publicKey, signature, encoder.encode(REQUEST_DOMAIN + body))).toBe(true);
  expect(await crypto.subtle.verify(algorithm, core.publicKey, signature, encoder.encode(REQUEST_DOMAIN + body))).toBe(false);
  const request = JSON.parse(body);
  requests.push(request);
  sent.push({body, signature: proof});
  if (options.dropFirst && requests.length === 1) throw new Error('test transport error');
  if (options.replay && retained) return retained.clone();
  const { issued_at_ms, expires_at_ms, ...scope } = request;
  expect(expires_at_ms - issued_at_ms).toBeLessThanOrEqual(30_000);
  const reply = {
   ...scope, request_sha256: await sha256Hex(body), original_generation: uuid('2'),
   original_operation_id: uuid('3'), original_purpose_id: uuid('4'),
   original_authorize_request_sha256: hex('e'), intent_sha256: hex('f'),
   original_display_expires_at_ms: at + 6000, handoff_expires_at_ms: at + 4000,
   observed_at_ms: runtimeAt,
  };
  options.wire?.(reply, requests.length);
  const signedBody = canonical(reply);
  const signer = options.wrongKey ? operator.privateKey : core.privateKey;
  const signed = await crypto.subtle.sign(algorithm, signer, encoder.encode(RESPONSE_DOMAIN + signedBody));
  const response = new Response(signedBody, {
   headers: { 'content-type': 'application/json', 'cache-control': 'no-store',
    [RESPONSE_SIGNATURE]: base64Url(signed) },
  });
  retained = response.clone();
  if (requests.length === 2 && options.revokeAfterReply) current = false;
  if (requests.length === 2 && options.endDuringRead) runtimeAt = at + 4000;
  return response;
 });
 const now = () => runtimeAt;
 const reader = await createCoreConsentReader(binding, now, fetcher as typeof fetch);
 return {reader, binding, lookup, fetcher, now, requests, sent,
  signal: new AbortController().signal};
}

describe('private operator Core consent reader, synthetic custodians only', () => {
 it('takes two exact signed observations and passes only the second to the protected effect', async () => {
  const fixture = await setup();
  const effect = vi.fn(async (proof, signal) => {
   expect(fixture.requests).toHaveLength(2);
   expect(proof.nonce).toBe(fixture.requests[1].nonce);
   expect(proof.request_sha256).toBe(await sha256Hex(fixture.sent[1].body));
   expect(signal.aborted).toBe(false);
   return 'synthetic-result';
  });
  await expect(fixture.reader(fixture.lookup, fixture.signal, effect)).resolves.toBe('synthetic-result');
  expect(effect).toHaveBeenCalledTimes(1);
  expect(fixture.requests[0].nonce).not.toBe(fixture.requests[1].nonce);
  expect(fixture.requests[1].expires_at_ms).toBe(at + 4000);
 });

 it('consumes a failed challenge and starts another invocation with entirely new nonces', async () => {
  const fixture = await setup({dropFirst: true});
  const effect = vi.fn(async () => 'synthetic-result');
  await expect(fixture.reader(fixture.lookup, fixture.signal, effect)).rejects.toThrow();
  expect(effect).not.toHaveBeenCalled();
  await expect(fixture.reader(fixture.lookup, fixture.signal, effect)).resolves.toBe('synthetic-result');
  expect(new Set(fixture.requests.map(request => request.nonce)).size).toBe(3);
  expect(effect).toHaveBeenCalledTimes(1);
 });

 it.each([
  { replay: true },
  { wrongKey: true },
  { wire: (proof: Record<string, unknown>) => { proof.signed_artifact_sha256 = hex('0'); } },
  { wire: (proof: Record<string, unknown>) => { proof.link = 'https://invalid.example'; } },
  { wire: (proof: Record<string, unknown>, attempt: number) => {
   if (attempt === 2) proof.original_generation = uuid('9');
  } },
  { revokeAfterReply: true },
  { endDuringRead: true },
 ])('refuses replay, other keys, changed or expired original and bad receipt scope', async fixtureOptions => {
  const fixture = await setup(fixtureOptions);
  const effect = vi.fn(async () => undefined);
  await expect(fixture.reader(fixture.lookup, fixture.signal, effect)).rejects.toThrow();
  expect(effect).not.toHaveBeenCalled();
 });

 it('rejects a shared signing principal and an origin containing transport data before network access', async () => {
  const fixture = await setup();
  await expect(createCoreConsentReader({
   ...fixture.binding, corePublicKey: fixture.binding.operatorPublicKey,
  }, fixture.now, fixture.fetcher as typeof fetch)).rejects.toThrow('host_wake_consent_distinct_keys');
  await expect(createCoreConsentReader({
   ...fixture.binding, origin: 'https://known-ha.example.test/other',
  }, fixture.now, fixture.fetcher as typeof fetch)).rejects.toThrow('host_wake_consent_origin');
  expect(fixture.fetcher).not.toHaveBeenCalled();
 });
});

import { env } from 'cloudflare:test';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { base64Encode, base64Url, sha256Hex } from '../../../src/crypto';
import { canonical } from '../../../src/surface-push/wire';
import installSchema from '../../../migrations/0002_install_tokens.sql?raw';
import hostSchema from '../../host-app-wake/schema.sql?raw';
import receivingSchema from '../schema.sql?raw';
import { decodeOperatorAuthorization, OPERATOR_AUTHORIZE, RECEIVING_VERSION } from '../wire';
import { OPERATOR_NATIVE_POLICY } from '../native-policy';
import { ReceivingStore } from '../receiving-store';
import {
 CONSENT_PATH, RESPONSE_DOMAIN, RESPONSE_SIGNATURE,
} from '../operator-consent/core-readback';
import closedWorker, { publishPreparedNativePolicy } from '../operator-consent/operator-worker';

const encode = new TextEncoder();
const digest = (c: string) => c.repeat(64);
const fixtureSecret = 'synthetic-only-operator-hmac-value';
const uuid = (c: string) => `${c.repeat(8)}-${c.repeat(4)}-4444-8444-${c.repeat(12)}`;
const algorithm = { name: 'ECDSA', hash: 'SHA-256' };

async function setup({ withdrawnOnReply = false } = {}) {
 const makeKey = () => crypto.subtle.generateKey(
  {name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign', 'verify']
 ) as Promise<CryptoKeyPair>;
 const operator = await makeKey();
 const core = await makeKey();
 const at = Date.now();
 let observed = at;
 const authorization = {
  version: RECEIVING_VERSION, method: 'POST', route: OPERATOR_AUTHORIZE, action: 'authorize',
  operation_id: 'fixture-operator-authorization', authorization_id: 'fixture-authorization',
  core_install_token_record_id: 'fixture-token-record', ha_install_id: 'fixture-ha-installation',
  native_key_ref: 'fixture-native-key-ref',
  paired_subject_binding_sha256: digest('1'), owner_binding: digest('2'),
  device_binding: digest('3'), source_binding: digest('4'), selected_ha_origin_sha256: digest('5'),
  identity_policy_sha256: digest('6'), deployment_policy_sha256: digest('7'),
  target: {host_bundle_id: 'dev.djconnect.ios', installation_id: 'fixture-native-installation'},
  platform: 'ios', apns_environment: 'sandbox', max_original_purpose_ms: 60_000,
  max_operations: 8, max_reserved_sends: 4, original_authorization_issued_at_ms: at - 1000,
  original_authorization_expires_at_ms: at + 10_000,
 };
 await env.DB.prepare('INSERT INTO install_tokens(id,ha_install_id,token_hash,token_prefix) VALUES (?,?,?,?)')
  .bind(authorization.core_install_token_record_id, authorization.ha_install_id, digest('a'), 'fixture').run();
 await new ReceivingStore(env.DB, 256).authorize(decodeOperatorAuthorization(authorization), digest('b'), at, at);
 const publicRoleScope = {
  paired_subject_binding_sha256: authorization.paired_subject_binding_sha256,
  owner_binding: authorization.owner_binding, device_binding: authorization.device_binding,
  source_binding: authorization.source_binding, target: authorization.target, platform: authorization.platform,
  apns_environment: authorization.apns_environment, native_key_id_b64: base64Encode(new Uint8Array(32)),
 };
 const {native_key_id_b64, ...role} = publicRoleScope;
 const policy = {
  version: RECEIVING_VERSION, method: 'POST', route: OPERATOR_NATIVE_POLICY, action: 'native_policy',
  operation_id: 'fixture-policy-operation', authorization_id: authorization.authorization_id,
  native_key_ref: authorization.native_key_ref, native_key_id_b64,
  profile: 'host_wake_apple_properties_attestation_v3',
  app_identifier: 'ZEML4LPXH4.dev.djconnect.ios', apns_team_id: 'ZEML4LPXH4',
  app_attest_environment: 'development', bundle_version: '40562',
  allowed_launch_validation_categories_b64: ['AwAAAA=='],
  signed_host_artifact_sha256: digest('c'), signed_environment_receipt_sha256: digest('d'),
  scope: {...role, selected_ha_origin_sha256: authorization.selected_ha_origin_sha256,
   identity_policy_sha256: authorization.identity_policy_sha256,
   deployment_policy_sha256: authorization.deployment_policy_sha256},
  original_policy_issued_at_ms: at - 500, original_policy_expires_at_ms: at + 8000,
 };
 const protectedAssignment = {
  schema_version: 1, origin: 'https://core.fixture.test',
  installation_id: authorization.ha_install_id, authorization_id: authorization.authorization_id,
  selected_ha_origin_sha256: authorization.selected_ha_origin_sha256, signed_artifact_sha256: digest('c'),
  signed_environment_receipt_sha256: digest('d'), original_policy_expires_at_ms: at + 10_000,
  operator_private_pkcs8_b64: base64Encode(await crypto.subtle.exportKey('pkcs8', operator.privateKey) as ArrayBuffer),
  operator_public_spki_b64: base64Encode(await crypto.subtle.exportKey('spki', operator.publicKey) as ArrayBuffer),
  core_public_spki_b64: base64Encode(await crypto.subtle.exportKey('spki', core.publicKey) as ArrayBuffer),
 };
 const body = canonical(policy);
 const timestamp = String(Math.floor(at / 1000));
 const hmac = await crypto.subtle.importKey('raw', encode.encode(fixtureSecret),
  {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
 const signature = [...new Uint8Array(await crypto.subtle.sign(
  'HMAC', hmac, encode.encode(timestamp + '.' + body)))].map(byte => byte.toString(16).padStart(2, '0')).join('');
 const lookup = {
  handoffId: uuid('1'), prepareRequestSha256: digest('e'),
  roleScopeSha256: await sha256Hex(canonical(publicRoleScope)), originalDeadlineMs: at + 4000,
 };
 let replies = 0;
 const active = {DB: env.DB, DJCONNECT_RELAY_SECRET: fixtureSecret,
  HOST_WAKE_CONSENT_ASSIGNMENT: canonical(protectedAssignment)};
 const fetcher = vi.fn(async (url: string, init?: RequestInit) => {
  expect(url).toBe(protectedAssignment.origin + CONSENT_PATH);
  const input = JSON.parse(init!.body as string);
  const {issued_at_ms, expires_at_ms, ...scope} = input;
  expect(issued_at_ms <= observed && observed < expires_at_ms).toBe(true);
  const signedBody = canonical({
   ...scope, request_sha256: await sha256Hex(init!.body as string), original_generation: uuid('2'),
   original_operation_id: uuid('3'), original_purpose_id: uuid('4'),
   original_authorize_request_sha256: digest('f'), intent_sha256: digest('9'),
   original_display_expires_at_ms: at + 9000, handoff_expires_at_ms: at + 4000, observed_at_ms: observed,
  });
  const stated = await crypto.subtle.sign(algorithm, core.privateKey, encode.encode(RESPONSE_DOMAIN + signedBody));
  replies++;
  if (withdrawnOnReply && replies === 2) await new ReceivingStore(env.DB, 256).withdrawAuthorization(authorization.authorization_id);
  return new Response(signedBody, {headers: {'content-type': 'application/json', 'cache-control': 'no-store',
   [RESPONSE_SIGNATURE]: base64Url(stated)}});
 });
 return {active, input: {body, timestamp, signature, lookup}, now: () => observed,
  fetcher: fetcher as typeof fetch, mockFetcher: fetcher, at};
}

describe('configured API operator entry and actual D1 policy persistence', () => {
 beforeAll(async () => {
  for (const text of [installSchema, hostSchema, receivingSchema]) {
   for (const sql of text.replace(/--[^\n]*/g, '').split(';').filter(v => v.trim())) {
    await env.DB.prepare(sql).run();
   }
  }
 });
 beforeEach(async () => {
  for (const table of ['host_wake_native_pending_policies', 'host_wake_operator_authorizations', 'install_tokens']) {
   await env.DB.prepare('DELETE FROM ' + table).run();
  }
 });

 it('uses the existing policy writer only after the configured role and second signed consent read', async () => {
  const valid = await setup();
  await expect(publishPreparedNativePolicy(valid.active, valid.input, valid.now, valid.fetcher))
   .resolves.toEqual({native_key_ref: 'fixture-native-key-ref', outcome: 'pending'});
  expect(valid.mockFetcher).toHaveBeenCalledTimes(2);
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(1);
  expect(closedWorker.fetch().status).toBe(404);
 });

 it('fails closed without assignment or valid independent HMAC before egress', async () => {
  const valid = await setup();
  await expect(publishPreparedNativePolicy({...valid.active, HOST_WAKE_CONSENT_ASSIGNMENT: undefined},
   valid.input, valid.now, valid.fetcher)).rejects.toThrow('host_wake_consent_assignment_required');
  await expect(publishPreparedNativePolicy(valid.active, {...valid.input, signature: digest('0')},
   valid.now, valid.fetcher)).rejects.toThrow();
  expect(valid.mockFetcher).not.toHaveBeenCalled();
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(0);
 });

 it('cannot install policy if the stored operator authority is withdrawn before the write', async () => {
  const valid = await setup({withdrawnOnReply: true});
  await expect(publishPreparedNativePolicy(valid.active, valid.input, valid.now, valid.fetcher)).rejects.toThrow();
  expect(valid.mockFetcher).toHaveBeenCalledTimes(2);
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(0);
 });
});

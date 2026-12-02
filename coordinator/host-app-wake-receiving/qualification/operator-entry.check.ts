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
import { createReceivingService } from '../service';
import type { AppEnv } from '../../../src/types';
import {
 CONSENT_AUDIENCE, CONSENT_PATH, CONSENT_VERSION, REQUEST_SIGNATURE, RESPONSE_DOMAIN, RESPONSE_SIGNATURE,
} from '../operator-consent/core-readback';
import closedWorker, { callbackOriginBinding, prepareAuthorizedNativePolicy, publishPreparedNativePolicy } from '../operator-consent/operator-worker';
import {
 INTENT_ACK_DOMAIN, INTENT_DOMAIN, INTENT_PATH, protectedRoleScopeSha256, receiveOperatorConsentIntent, type AcceptedIntentJob,
} from '../operator-consent/operator-intent';

const encode = new TextEncoder();
const digest = (c: string) => c.repeat(64);
const fixtureSecret = 'synthetic-only-operator-hmac-value';
const uuid = (c: string) => `${c.repeat(8)}-${c.repeat(4)}-4444-8444-${c.repeat(12)}`;
const algorithm = { name: 'ECDSA', hash: 'SHA-256' };

async function setup({ withdrawnOnReply = false, platform = 'ios' }:
 {withdrawnOnReply?: boolean; platform?: 'ios' | 'ipados'} = {}) {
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
  platform, apns_environment: 'sandbox' as const, max_original_purpose_ms: 60_000,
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
  HOST_WAKE_CONSENT_ASSIGNMENT: canonical({...protectedAssignment,
   origin_binding_sha256: await callbackOriginBinding(protectedAssignment)})};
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
  fetcher: fetcher as typeof fetch, mockFetcher: fetcher, at, core, operator, publicRoleScope, authorization};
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

 it('fails mismatching protected origin commitment before using a Core key or opening HTTPS', async () => {
  const valid = await setup();
  const tampered = {...JSON.parse(valid.active.HOST_WAKE_CONSENT_ASSIGNMENT),
   origin: 'https://other.fixture.test'};
  await expect(publishPreparedNativePolicy({...valid.active,
   HOST_WAKE_CONSENT_ASSIGNMENT: canonical(tampered)}, valid.input, valid.now, valid.fetcher))
   .rejects.toThrow('host_wake_consent_origin');
  expect(valid.mockFetcher).not.toHaveBeenCalled();
 });

 it('requires a current handoff for a designated installation without changing legacy ones', async () => {
  const valid = await setup();
  const direct = (selection: string) => {
   const service = createReceivingService({env: {...valid.active,
    HOST_WAKE_CONSENT_MANAGED_INSTALLATIONS: selection} as unknown as AppEnv,
    now: valid.now, fetcher: valid.fetcher, capacity: 256});
   const {body, timestamp, signature} = valid.input;
   return service.handle(new Request('https://api.djconnect.dev' + OPERATOR_NATIVE_POLICY, {
    method: 'POST', body, headers: {'content-type': 'application/json',
     'x-djconnect-timestamp': timestamp, 'x-djconnect-signature': signature},
   }));
  };
  expect((await direct(canonical([valid.authorization.ha_install_id]))).status).toBe(403);
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(0);
  expect((await direct(canonical(['other-approved-installation']))).status).toBe(200);
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(1);
  expect(valid.mockFetcher).not.toHaveBeenCalled();
 });

 it.each([
  ['ios', 'iphone', 'ipad_mini', false],
  ['ipados', 'ipad_mini', 'iphone', false],
  ['ipados', 'ipad_mini', 'iphone', true],
 ] as const)(
  'admits the signed %s intent under the protected release assignment (%s, %s, %s)', async (platform, profile, other, firstIPadKey) => {
  const valid = await setup({platform});
  const intentOrigin = 'https://api.fixture.test';
  const notice = {
   version: CONSENT_VERSION, audience: CONSENT_AUDIENCE,
   installation_id: valid.authorization.ha_install_id, handoff_id: valid.input.lookup.handoffId,
   prepare_request_sha256: valid.input.lookup.prepareRequestSha256,
   scope_sha256: valid.input.lookup.roleScopeSha256, signed_artifact_sha256: digest('c'),
   signed_environment_receipt_sha256: digest('d'), original_generation: uuid('2'),
   original_operation_id: uuid('3'), original_purpose_id: uuid('4'),
   original_authorize_request_sha256: digest('f'), intent_sha256: digest('9'),
   handoff_expires_at_ms: valid.at + 4000, observed_at_ms: valid.at,
   role_scope: valid.publicRoleScope, nonce: base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
  };
  const pact = { ingressOrigin: intentOrigin, installationId: valid.authorization.ha_install_id,
   authorizationId: valid.authorization.authorization_id, firstIPadKey,
   roleScopeSha256: await protectedRoleScopeSha256(valid.publicRoleScope, firstIPadKey),
   signedArtifactSha256: digest('c'), signedEnvironmentReceiptSha256: digest('d'),
   expiresAtMs: valid.at + 9000, coreVerifyKey: valid.core.publicKey,
   apiSigningKey: valid.operator.privateKey, apiVerifyKey: valid.operator.publicKey, isCurrent: () => true };
  const seen = new Map<string, AcceptedIntentJob>();
  const acceptAndSchedule = vi.fn(async (job: AcceptedIntentJob) => {
   if(seen.has(job.intent.handoff_id)) return false;
   seen.set(job.intent.handoff_id, job);
   return true;
  });
  const receiver = async (value: object, key: CryptoKey = valid.core.privateKey) => {
   const body = canonical(value);
   const signature = await crypto.subtle.sign(algorithm, key, encode.encode(INTENT_DOMAIN + body));
   return receiveOperatorConsentIntent(new Request(intentOrigin + INTENT_PATH, {method: 'POST', body,
    headers: {'content-type': 'application/json', [RESPONSE_SIGNATURE]: base64Url(signature)}}),
    pact, {acceptAndSchedule}, valid.now);
  };
  expect((await receiver(notice, valid.operator.privateKey)).status).toBe(403);
  expect((await receiver({...notice, signed_environment_receipt_sha256: digest('0')})).status).toBe(403);
  if (firstIPadKey) {
   const {native_key_id_b64: _, ...knownRole} = valid.publicRoleScope;
   expect(pact.roleScopeSha256).toBe(await sha256Hex(canonical(['DJC-HOST-WAKE-IPAD-FIRST-KEY-ROLE-V1', knownRole])));
   expect((await receiver({...notice, scope_sha256: pact.roleScopeSha256})).status).toBe(403);
   for (const role_scope of [
    {...notice.role_scope, device_binding: digest('0')},
    {...notice.role_scope, owner_binding: digest('0')},
    {...notice.role_scope, platform: 'ios'},
   ]) {
    expect((await receiver({...notice, role_scope,
     scope_sha256: await sha256Hex(canonical(role_scope))})).status).toBe(403);
   }
  }
  expect(acceptAndSchedule).not.toHaveBeenCalled();

  const accepted = await receiver(notice);
  expect(accepted.status).toBe(202);
  const ack = await accepted.text();
  const signature = Uint8Array.from(atob(accepted.headers.get(REQUEST_SIGNATURE)!
   .replaceAll('-', '+').replaceAll('_', '/') + '=='), character => character.charCodeAt(0));
  expect(await crypto.subtle.verify(algorithm, valid.operator.publicKey, signature,
   encode.encode(INTENT_ACK_DOMAIN + ack))).toBe(true);
  expect(JSON.parse(ack)).toEqual({version: CONSENT_VERSION, audience: CONSENT_AUDIENCE,
   intent_request_sha256: await sha256Hex(canonical(notice)), nonce: notice.nonce,
   handoff_id: notice.handoff_id, authorization_id: valid.authorization.authorization_id,
   accepted_at_ms: valid.at});
  expect((await receiver(notice)).status).toBe(409);
  expect(seen.size).toBe(1);
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(0);
  expect(valid.mockFetcher).not.toHaveBeenCalled();
  const configured = {...valid.active, HOST_WAKE_CONSENT_INTENT_ASSIGNMENT: '{}'};
  await expect(publishPreparedNativePolicy(configured, valid.input,
   valid.now, valid.fetcher)).rejects.toThrow('host_wake_consent_intent_unavailable');
  const job = seen.get(notice.handoff_id)!;
  await expect(publishPreparedNativePolicy(configured, {...valid.input, acceptedIntent: {
   ...job, intent: {...job.intent, original_generation: uuid('5')},
  }}, valid.now, valid.fetcher)).rejects.toThrow('host_wake_consent_intent_changed');
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(0);
  const productionShape = {...configured,
   HOST_WAKE_CONSENT_INTENT_ASSIGNMENT: canonical({schema_version: firstIPadKey ? 2 : 1, ingress_origin: intentOrigin,
    role_scope_sha256: pact.roleScopeSha256}),
   HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT: canonical({
    schema_version: 1, kind: `verified_internal_${profile}_host_release`, run_id: '10',
    relay_source_sha: 'a'.repeat(40), candidate_sha: 'b'.repeat(40),
    manifest_id: `release-apple-internal-4.1.0-40562-${profile.replace('_', '-')}`,
    signed_receipt_artifact_id: '20', physical_deployment_artifact_id: '30',
    signed_artifact_sha256: digest('c'), signed_environment_receipt_sha256: digest('d'),
    bundle_version: '40562', apns_environment: 'sandbox', app_attest_environment: 'development',
   }),
  };
  valid.mockFetcher.mockClear();
  const badRelease = {...JSON.parse(productionShape.HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT),
   physical_deployment_artifact_id: '20'};
  await expect(prepareAuthorizedNativePolicy({...productionShape,
   HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT: canonical(badRelease)}, job, valid.now, valid.fetcher))
   .rejects.toThrow('host_wake_consent_release_unavailable');
  const differentHost = {...JSON.parse(productionShape.HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT),
   kind: `verified_internal_${other}_host_release`};
  await expect(prepareAuthorizedNativePolicy({...productionShape,
   HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT: canonical(differentHost)}, job, valid.now, valid.fetcher))
   .rejects.toThrow(firstIPadKey ? 'host_wake_consent_release_unavailable' : 'host_wake_native_authority');
  expect(valid.mockFetcher).not.toHaveBeenCalled();
  const prepared = await prepareAuthorizedNativePolicy(productionShape, job, valid.now, valid.fetcher);
  expect(valid.mockFetcher).toHaveBeenCalledTimes(2);
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(0);
  expect(JSON.parse(prepared.body)).toMatchObject({bundle_version: '40562', scope: {platform},
   original_policy_expires_at_ms: valid.at + 9000});
  await expect(publishPreparedNativePolicy(productionShape, {...prepared,
   lookup: valid.input.lookup, acceptedIntent: job}, valid.now, valid.fetcher))
   .resolves.toEqual({native_key_ref: 'fixture-native-key-ref', outcome: 'pending'});
  expect(valid.mockFetcher).toHaveBeenCalledTimes(4);
 });

 it('cannot install policy if the stored operator authority is withdrawn before the write', async () => {
  const valid = await setup({withdrawnOnReply: true});
  await expect(publishPreparedNativePolicy(valid.active, valid.input, valid.now, valid.fetcher)).rejects.toThrow();
  expect(valid.mockFetcher).toHaveBeenCalledTimes(2);
  expect(await env.DB.prepare('SELECT count(*) n FROM host_wake_native_pending_policies').first('n')).toBe(0);
 });
});

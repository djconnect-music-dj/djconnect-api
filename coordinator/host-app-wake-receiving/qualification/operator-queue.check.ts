import {env, runInDurableObject, runDurableObjectAlarm} from 'cloudflare:test';
import {expect, it} from 'vitest';
import {base64Encode,base64Url,sha256Hex} from '../../../src/crypto';
import {canonical} from '../../../src/surface-push/wire';
import {CONSENT_AUDIENCE, CONSENT_VERSION} from '../operator-consent/core-readback';
import type {AcceptedIntentJob} from '../operator-consent/operator-intent';
import type {HostWakeConsentJobQueue} from '../operator-consent/operator-worker';

const namespace = (env as unknown as {
 HOST_WAKE_CONSENT_QUEUE: DurableObjectNamespace<HostWakeConsentJobQueue>;
}).HOST_WAKE_CONSENT_QUEUE;

async function job(installation = 'queue-install-fixture'): Promise<AcceptedIntentJob> {
 const role_scope = {
  owner_binding:'4'.repeat(64), source_binding:'5'.repeat(64), device_binding:'6'.repeat(64),
  paired_subject_binding_sha256:'7'.repeat(64), platform:'ios', apns_environment:'sandbox',
  target:{host_bundle_id:'dev.djconnect.ios',installation_id:'independent-device-fixture'},
  native_key_id_b64:base64Encode(new Uint8Array(32)),
 } as const;
 const scope_sha256 = await sha256Hex(canonical(role_scope));
 const at = Date.now();
 return {authorization_id:'queue-auth-fixture', intent_request_sha256:'0'.repeat(64), not_after_ms:at+10_000,
  intent: {version:CONSENT_VERSION, audience:CONSENT_AUDIENCE, installation_id:installation,
   handoff_id:crypto.randomUUID(), prepare_request_sha256:'1'.repeat(64),
   scope_sha256, signed_artifact_sha256:'a'.repeat(64),
   signed_environment_receipt_sha256:'b'.repeat(64), observed_at_ms:at, handoff_expires_at_ms:at+10_000,
   original_generation:crypto.randomUUID(), original_operation_id:crypto.randomUUID(),
   original_purpose_id:crypto.randomUUID(), original_authorize_request_sha256:'2'.repeat(64),
   intent_sha256:'3'.repeat(64), nonce:base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer),
   role_scope,
  }};
}

it('atomically accepts at most one original and scrubs its job before private dispatch', async () => {
 const queue = namespace.get(namespace.idFromName('queue-install-fixture'));
 await runInDurableObject(queue, async (_instance,state) => {
  await state.storage.deleteAll();
  await state.storage.deleteAlarm();
 });
 const invocation = await job();
 await expect(queue.acceptAndSchedule(await job('unselected-fixture'))).resolves.toBe(false);
 const claims = await Promise.all([
  queue.acceptAndSchedule(invocation), queue.acceptAndSchedule(await job()), queue.acceptAndSchedule(invocation),
 ]);
 expect(claims.filter(Boolean)).toHaveLength(1);
 await runDurableObjectAlarm(queue);
 const consumed = await runInDurableObject(queue, async(instance,state) => {
  await instance.alarm?.();
  return await state.storage.get<Record<string,unknown>>('accepted-original');
 });
 expect(consumed).toMatchObject({state:'dispatched'});
 expect(consumed).not.toHaveProperty('job');
 expect(await queue.acceptAndSchedule(invocation)).toBe(false);
});

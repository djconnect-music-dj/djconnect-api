import { createExecutionContext, env } from 'cloudflare:test';
import { expect, it } from 'vitest';
import worker from '../src/index';

const url = 'https://api.djconnect.dev/v1/push/host-app-wake/operator/consent-intents';
const coreSignature = { 'x-djconnect-core-consent-signature': 'test-local-deny-only-binding' };

it('delegates only the exact signed Core path to the configured private entrypoint', async () => {
    const call = (path: string, init?: RequestInit) =>
        worker.fetch(new Request(path, init), env, createExecutionContext());
    const delegated = await call(url, { method: 'POST', headers: coreSignature });
    expect(delegated.status).toBe(404);
    expect(await delegated.text()).toBe('');
    expect((await call(url, { method: 'POST' })).status).toBe(403);
    expect((await call(url, { method: 'POST', headers: { ...coreSignature, origin: 'https://vibecast.tv' } })).status).toBe(403);
    expect((await call(url + '?client=ios', { method: 'POST', headers: coreSignature })).status).toBe(404);
});

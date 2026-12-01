import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

const deny = () => new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } });

export class HostWakeConsentOperator extends WorkerEntrypoint {
	receiveConsentIntent() { return deny(); }
}

export class HostWakeConsentPolicyPreparer extends WorkerEntrypoint {
	prepareAuthorizedNativePolicy() { return null; }
}

export class HostWakeConsentJobQueue extends DurableObject {
	acceptAndSchedule() { return false; }
	alarm() {}
}

export default { fetch: deny };

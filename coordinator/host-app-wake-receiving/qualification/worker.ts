import {WorkerEntrypoint} from 'cloudflare:workers';
export {HostWakeConsentJobQueue} from '../operator-consent/operator-worker';

/** Qualification actor deliberately has no positive authority. */
export class RefusingConsentPolicyPreparer extends WorkerEntrypoint {
 prepareAuthorizedNativePolicy() {return null;}
}

export default {fetch(){return new Response('qualification only',{status:503});}};

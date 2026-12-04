/** Private production-prefix composition. UTC observation is not admission. */
import type {AppEnv} from '../types';
import {dispatchOrdinaryHostWakeRequest} from './ordinary-runtime';
import {createReceivingService,type ReceivingOptions} from '../../coordinator/host-app-wake-receiving/service';
import {privateError} from '../../coordinator/host-app-wake-receiving/server-reply';
const PREFIX='/v1/push/host-app-wake';
const INTENT_PATH=PREFIX+'/operator/consent-intents';
const INTENT_URL='https://api.djconnect.dev'+INTENT_PATH;
const CORE_SIGNATURE='x-djconnect-core-consent-signature';
const CLIENT_HEADERS=['authorization','cookie','origin','x-djconnect-device-id','x-djconnect-client-type'];

interface HostWakeIntentBinding {
 receiveConsentIntent(request:Request):Promise<Response>;
}

async function dispatchConsentIntent(request:Request, environment:unknown):Promise<Response>{
 if(request.method!=='POST'||request.url!==INTENT_URL)return privateError('host_wake_receiving_route',404);
 if(CLIENT_HEADERS.some(header=>request.headers.has(header))||!request.headers.has(CORE_SIGNATURE)){
  return privateError('host_wake_server_transport',403);
 }
 const env=environment as {HOST_WAKE_CONSENT_OPERATOR?:HostWakeIntentBinding};
 try{
  const operator=env.HOST_WAKE_CONSENT_OPERATOR;
  // The main production Worker has no binding until the separately approved
  // private release is active. Only that Worker authenticates the unchanged
  // signed original and schedules its one-use operation.
  if(operator)return await operator.receiveConsentIntent(request);
 }catch{
  return privateError('host_wake_receiving_unavailable',503);
 }
 return privateError('host_wake_receiving_unavailable',503);
}

// Source-selected mount. Every request still requires its existing private
// principal/custodian and saved original/native policy gates.
const PRIVATE_RECEIVING_HTTP_ENABLED=true as boolean;
export interface OriginalReceivingPorts {capturedAt:number;observeUTC:()=>number;fetcher:typeof fetch;capacity:number}
/** Explicit trusted composition port. No default clock/transport/currentness.
 * Request identity binds the original caller capture; every later clock read
 * remains an actual UTC observation, even before the first await.
 * Existing request-window regression/expiry/cancellation gates remain owning. */
export function receiveOriginalPrivateRequest(request:Request,env:AppEnv,ports:OriginalReceivingPorts):Promise<Response>{
 if(!Number.isSafeInteger(ports.capturedAt)||ports.capturedAt<0||typeof ports.observeUTC!=='function'||typeof ports.fetcher!=='function')return Promise.resolve(privateError('host_wake_receiving_unavailable',503));
 const options:ReceivingOptions={env,capacity:ports.capacity,fetcher:ports.fetcher,now:ports.observeUTC,originalRequestCapture:Object.freeze({request,capturedAt:ports.capturedAt})};
 try{const service=createReceivingService(options);return service.handle(request).finally(()=>service.close());}
 catch{return Promise.resolve(privateError('host_wake_receiving_unavailable',503));}
}
/** Root caller invokes this synchronously BEFORE its first unrelated await.
 * Other namespaces are untouched; no caller/env boolean selects this mount. */
export function dispatchPrivateReceivingRequest(request:Request,env:unknown,observeUTC:()=>number,fetcher:typeof fetch):Promise<Response>|undefined{
 const path=new URL(request.url).pathname;if(path!==PREFIX&&!path.startsWith(PREFIX+'/'))return undefined;
 const ordinary=dispatchOrdinaryHostWakeRequest(request,env,observeUTC,fetcher);
 if(ordinary)return ordinary;
 if(!PRIVATE_RECEIVING_HTTP_ENABLED)return Promise.resolve(privateError('host_wake_receiving_unavailable',503));
 if(path===INTENT_PATH)return dispatchConsentIntent(request,env);
 // Actual platform UTC only; no claim about Core/Apple clock qualification.
 try{const capturedAt=observeUTC();return receiveOriginalPrivateRequest(request,env as AppEnv,{capturedAt,observeUTC,fetcher,capacity:256});}
 catch{return Promise.resolve(privateError('host_wake_receiving_unavailable',503));}
}

import {readFirstKeyBody} from "../native-push/first-key-service";
import {closed} from "../surface-push/issuer-wire";
import {need, SurfaceError} from "../surface-push/wire";
import type {AppEnv} from "../types";
import {boundedWork} from "../watch-moment/service";
import {createBoundOrdinaryAlertConsentRegistry} from "./consent";

import {projectReleaseAuthority,type ProjectReleaseRuntimeConfig} from "../native-push/project-release-runtime";

const origin="https://api.djconnect.dev";
const path="/v1/push/native/installation/alerts/consent";
const headers={"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const unavailable="ordinary_alert_consent_unavailable";
type Environment=AppEnv & ProjectReleaseRuntimeConfig & {
 readonly NATIVE_PAIRED_TRANSPORT_ENABLED?:string;
 readonly ORDINARY_ALERT_CONSENT_ENABLED?:string;
 readonly ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED?:string;
};

/** Approved source boundary for mobile consent. Delivery remains separately owned. */
export function dispatchOrdinaryAlertConsentRequest(request:Request, environment:unknown, now=Date.now):Promise<Response>|undefined {
 const resource=new URL(request.url).pathname;
 if (![path,path+"/challenge",path+"/status"].includes(resource)) return undefined;
 return (async()=>{
  try {
   const env=environment as Environment, db=env.DB;
   const macEnabled=env.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED==="1";
   const authority=projectReleaseAuthority(env);
   const current=()=>env.DB===db && env.NATIVE_PAIRED_TRANSPORT_ENABLED==="1" && env.ORDINARY_ALERT_CONSENT_ENABLED==="1"
    && (env.ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED==="1")===macEnabled && projectReleaseAuthority(env)===authority;
   need(current(),unavailable,503);
   need(request.method==="POST" && request.url===origin+resource && !request.headers.has("origin")
    && !request.headers.has("cookie"),"ordinary_alert_consent_route",404);
   const bearer=/^Bearer (djci_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization")??"")?.[1];
   need(bearer,unavailable,401);
   const signal=AbortSignal.any([request.signal,AbortSignal.timeout(10_000)]);
   const input=await boundedWork(readFirstKeyBody(request,resource===path?8192:4096,true),signal);
   const registry=createBoundOrdinaryAlertConsentRegistry(db,current,now,macEnabled,authority);
   let result;
   if (resource===path+"/challenge") result=await registry.issue(bearer,input,signal);
   else if (resource===path+"/status") result=await registry.readback(bearer,input,signal);
   else {
    need(input && typeof input==="object" && !Array.isArray(input));
    closed(input,Object.hasOwn(input,"apns_token") ? ["proof","apns_token"] : ["proof"]);
    result=await registry.apply(bearer,input.proof,input.apns_token,signal);
   }
   need(current() && !signal.aborted,unavailable,503);
   return Response.json(result,{headers});
  } catch (error) {
   return Response.json({error:error instanceof SurfaceError?error.code:unavailable},
    {status:error instanceof SurfaceError?error.status:503,headers});
  }
 })();
}

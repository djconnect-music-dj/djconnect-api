import {projectReleaseAuthority} from "../native-push/project-release-runtime";
import {base64Decode,base64Encode} from "../crypto";
import {need} from "../surface-push/wire";
import type {ApnsEnvironment,AppEnv} from "../types";
import {selectOrdinaryProviderFamily} from "./ordinary-distribution";
import {createOrdinaryHostWakeIssuer,ordinaryHostWakeOfferPath,ordinaryHostWakeReadinessPath} from "./ordinary-issuer";
import {createOrdinaryNativeRoleHttp,ordinaryNativeRolePrefix} from "./ordinary-native-role";
import {createOrdinaryHostWakeWitnessHttp,ordinaryHostWakeWitnessPrefix} from "./ordinary-paired-witness";
import {createOrdinaryOriginHttp,ordinaryOriginPrefix} from "./ordinary-origin";
import {createOrdinaryTargetHttp,ordinaryTargetPrefix} from "./ordinary-target";
import {createOrdinaryOutboundWakeHttp,ordinaryWakePrefix} from "./ordinary-wake";

export type OrdinaryHostWakeProvider=NonNullable<Parameters<typeof selectOrdinaryProviderFamily>[1][ApnsEnvironment]>;
interface OrdinaryHostWakeEnvironment extends AppEnv {
 readonly PROJECT_RELEASE_CATALOG_AUTHORITY?:string;
 readonly NATIVE_PAIRED_TRANSPORT_ENABLED?:string;
 readonly ORDINARY_HOST_WAKE_ENABLED?:string;
 readonly ORDINARY_HOST_WAKE_TOKEN_ENCRYPTION_KEY?:string;
 readonly ORDINARY_HOST_WAKE_SANDBOX_APNS_KEY_ID?:string;
 readonly ORDINARY_HOST_WAKE_SANDBOX_APNS_PRIVATE_KEY?:string;
 readonly ORDINARY_HOST_WAKE_PRODUCTION_APNS_KEY_ID?:string;
 readonly ORDINARY_HOST_WAKE_PRODUCTION_APNS_PRIVATE_KEY?:string;
}

const team="ZEML4LPXH4";
const appTopic="dev.djconnect.ios";
const headers={"cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"};
const runtimeBindings=[
 "DB","PROJECT_RELEASE_CATALOG_AUTHORITY","NATIVE_PAIRED_TRANSPORT_ENABLED","ORDINARY_HOST_WAKE_ENABLED","ORDINARY_HOST_WAKE_TOKEN_ENCRYPTION_KEY",
 "ORDINARY_HOST_WAKE_SANDBOX_APNS_KEY_ID","ORDINARY_HOST_WAKE_SANDBOX_APNS_PRIVATE_KEY",
 "ORDINARY_HOST_WAKE_PRODUCTION_APNS_KEY_ID","ORDINARY_HOST_WAKE_PRODUCTION_APNS_PRIVATE_KEY",
] as const;
const unavailable=()=>Response.json({error:"host_wake_ordinary_runtime_unavailable"},{status:503,headers});

function selectedProvider(environment:ApnsEnvironment,keyID:string|undefined,privateKey:string|undefined):OrdinaryHostWakeProvider|undefined {
 if (!keyID || !privateKey) return undefined;
 return Object.freeze({environment,topic:appTopic,APNS_TEAM_ID:team,APNS_KEY_ID:keyID,APNS_PRIVATE_KEY:privateKey});
}

/** Normal app background delivery. Its own explicit app-topic custody and
 * neutral-pair prerequisite are independent of terminal ActivityKit or legacy
 * operator APNs. Unconfigured requests never fall back to those routes. */
export function dispatchOrdinaryHostWakeRequest(request:Request,environment:unknown,now:()=>number,fetcher:typeof fetch):Promise<Response>|undefined {
 const path=new URL(request.url).pathname;
 const issuer=path===ordinaryHostWakeOfferPath || path===ordinaryHostWakeReadinessPath;
 if (!issuer && path!==ordinaryHostWakeWitnessPrefix.slice(0,-1) && !path.startsWith(ordinaryHostWakeWitnessPrefix)) return undefined;
 return (async()=>{
  try {
   const env=environment as OrdinaryHostWakeEnvironment;
   const snapshot=Object.freeze(Object.fromEntries(runtimeBindings.map(name=>[name,env[name]]))) as
    Pick<OrdinaryHostWakeEnvironment,typeof runtimeBindings[number]>;
   const current=()=>snapshot.NATIVE_PAIRED_TRANSPORT_ENABLED==="1" && snapshot.ORDINARY_HOST_WAKE_ENABLED==="1" &&
    runtimeBindings.every(name=>env[name]===snapshot[name]);
   if (!current()) return unavailable();
   const db=snapshot.DB;
   const catalog=projectReleaseAuthority(snapshot);
   const providers=Object.freeze({
    sandbox:selectedProvider("sandbox",snapshot.ORDINARY_HOST_WAKE_SANDBOX_APNS_KEY_ID,snapshot.ORDINARY_HOST_WAKE_SANDBOX_APNS_PRIVATE_KEY),
    production:selectedProvider("production",snapshot.ORDINARY_HOST_WAKE_PRODUCTION_APNS_KEY_ID,snapshot.ORDINARY_HOST_WAKE_PRODUCTION_APNS_PRIVATE_KEY),
   });
   const encryptionKey=()=>{
    const source=snapshot.ORDINARY_HOST_WAKE_TOKEN_ENCRYPTION_KEY;
    need(typeof source==="string" && current());
    const raw=base64Decode(source);
    try {need(raw.byteLength===32 && base64Encode(raw)===source);}
    finally {raw.fill(0);}
    return source;
   };
   const withdraw=path===ordinaryHostWakeWitnessPrefix+"withdraw";
   if (!withdraw) {
    encryptionKey();
    need(providers.sandbox || providers.production);
   }

   if (issuer) return await createOrdinaryHostWakeIssuer(db,providers,current,now,catalog)(request) ?? unavailable();
   if (path.startsWith(ordinaryNativeRolePrefix)) return await createOrdinaryNativeRoleHttp(db,current,now,fetcher,catalog)(request) ?? unavailable();
   if (path.startsWith(ordinaryOriginPrefix)) return await createOrdinaryOriginHttp(db,current,now,catalog)(request) ?? unavailable();
   if (path.startsWith(ordinaryTargetPrefix)) return await createOrdinaryTargetHttp(db,encryptionKey,current,providers,now,catalog)(request) ?? unavailable();
   if (path.startsWith(ordinaryWakePrefix)) return await createOrdinaryOutboundWakeHttp(db,providers,encryptionKey,current,fetcher,now,catalog)(request) ?? unavailable();
   return await createOrdinaryHostWakeWitnessHttp(db,current,now)(request) ?? unavailable();
  } catch {return unavailable();}
 })();
}

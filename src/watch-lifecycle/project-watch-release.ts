/** Private, role-restricted release provenance. Never mount as an HTTP route. */
import {createProtectedProjectReleaseIntake,readNativeWatchMomentProjectRelease,
 type ProjectReleaseProducerPin,type ProtectedProjectReleaseProvenance} from "../native-push/project-release-catalog";
import {need} from "../surface-push/wire";
import {watchMomentProtectedApplePolicy,watchMomentRole} from "./moment-recipient-admission";

/** Provided only by the protected release control plane, not Worker vars or
 * request data. It must order issuer/receipt retirement with owners before
 * exposing the change. A D1 poll is not this synchronous admission fence. */
export interface ProjectWatchReleaseIssuer {
 // This pin is set only by the independently reviewed issuer, never by the client.
 readonly watchProfile?:"watch_moments_testflight"|"watch_moments_internal";
 readonly producer: Omit<ProjectReleaseProducerPin,"profile">;
 readonly catalogAuthority:string;
 verify(bytes:Uint8Array<ArrayBuffer>,evidence:Uint8Array<ArrayBuffer>,signal:AbortSignal):
  Promise<ProtectedProjectReleaseProvenance|null>;
 captureReleaseFence(descriptorDigest:string): (()=>void)|null;
}

function current(check:()=>void) {
 const result:unknown=check();
 if(result===undefined)return;
 if(result instanceof Promise)void result.catch(()=>{});
 throw Error("watch_release_authority_not_current");
}

export function createProjectWatchReleaseAuthority(db:D1Database,issuer:Readonly<ProjectWatchReleaseIssuer>,now=Date.now) {
 const authority=issuer.catalogAuthority, verify=issuer.verify.bind(issuer), capture=issuer.captureReleaseFence.bind(issuer);
 const selected=issuer.watchProfile;
 const profile=selected===undefined?"watch_moments_testflight":selected;
 need(profile==="watch_moments_testflight"||profile==="watch_moments_internal");
 const intake=createProtectedProjectReleaseIntake(db,{...issuer.producer,profile},verify,authority,now);
 return Object.freeze({
  // Only the private release issuer binding may submit independently authenticated evidence.
  admitPinnedWatch: intake,
  admitWatchTestFlight: async (raw:string,evidence:Uint8Array<ArrayBuffer>,signal:AbortSignal)=>{
   need(profile==="watch_moments_testflight");
   return intake(raw,evidence,signal);
  },
  async readRelease(descriptorDigest:string,signal:AbortSignal) {
   try {
    const fence=capture(descriptorDigest);
    if(!fence)return null;
    const membership=await readNativeWatchMomentProjectRelease(db,authority,descriptorDigest,signal,now,profile);
    const release=Object.freeze({platform:"watchos",bundle_id:"dev.djconnect.ios.watch",team_id:"ZEML4LPXH4",
     signed_build:membership.signedBuild,distribution:membership.distribution,apns_environment:membership.apns,
     protected_release_receipt_sha256:membership.descriptorDigest} as const);
    watchMomentProtectedApplePolicy(release);
    const assertCurrent=()=>{
     signal.throwIfAborted();
     need(now()<membership.expiresAtMs);
     current(fence);
    };
    assertCurrent();
    return Object.freeze({role:watchMomentRole,release,expiresAtMs:membership.expiresAtMs,assertCurrent});
   } catch {return null;}
  },
 });
}

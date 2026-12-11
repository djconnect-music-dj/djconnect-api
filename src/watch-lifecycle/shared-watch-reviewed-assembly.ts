/** Builds named private runtime classes and an operator adapter, never a public route. */
import {createWatchBrokerRoutePreflight,createD1WatchMomentAuthority,createProjectWatchMomentServing,createSharedWatchMomentServing,withProjectWatchReleaseAuthority} from "./shared-watch-moment-runtime";
import {createProjectWatchReleaseAuthority,type ProjectWatchReleaseIssuer} from "./project-watch-release";
import {createSharedWatchOwnerProjection,type WatchOwnerProjectionAuthority} from "./shared-watch-owner-projection";

type ReviewRuntime=Parameters<typeof createProjectWatchMomentServing>[0];
type ServingEnv=Parameters<ReviewRuntime>[0];
type OperatorPlane=Omit<WatchOwnerProjectionAuthority,"readRelease">;

export interface ReviewedWatchServingAuthority {
 /** Reviewed code wiring, never a JSON/boolean switch. */
 selectRuntime: ReviewRuntime;
 releaseIssuer: Readonly<ProjectWatchReleaseIssuer>;
 /** Authenticates committed machine/pair intent and holds the stable owner
  * fence across projection. No asynchronous D1 observation may implement it. */
 selectOperatorPlane(env:ServingEnv): Readonly<OperatorPlane>|null;
}

export function createReviewedWatchProductionAssembly(reviewed?:Readonly<ReviewedWatchServingAuthority>) {
 const byEnvironment=new WeakMap<object,ReturnType<typeof createProjectWatchReleaseAuthority>>();
 const catalog=(env:ServingEnv)=>{
  if(!reviewed)throw Error("watch_project_release_issuer_not_provisioned");
  let value=byEnvironment.get(env);
  if(!value){value=createProjectWatchReleaseAuthority(env.DB,reviewed.releaseIssuer);byEnvironment.set(env,value);}
  return value;
 };
 // One selection contract for both the bridge target and the receiving stable actor.
 const classes=reviewed?createProjectWatchMomentServing(env=>{
  if(!reviewed)return null;
  try {
   // A deploy selector must not admit sends before negative/projection ordering
   // has its actual protected owner plane.
   if(!reviewed.selectOperatorPlane(env))return null;
   return reviewed.selectRuntime(env);
  }catch{return null;}
 },reviewed.releaseIssuer):createSharedWatchMomentServing();
 return Object.freeze({...classes,
  /** Restricted operator code only. Neither this nor intake is a user-facing RPC. */
  ownerProjection(env:ServingEnv) {
   if(!reviewed)return null;
   try {
    const operator=reviewed.selectOperatorPlane(env);
    if(!operator)return null;
    const runtime=reviewed.selectRuntime(env);
    if(!runtime)return null;
    const qualified=withProjectWatchReleaseAuthority(runtime,catalog(env));
    return createSharedWatchOwnerProjection(env.DB,{
     admit:operator.admit.bind(operator),
     withOwnerTransition:operator.withOwnerTransition.bind(operator),
     readRelease:qualified.readRelease,
    });
   }catch{return null;}
  },
  brokerVerification(env:ServingEnv) {
   if(!reviewed)return null;
   try {
    if(!reviewed.selectOperatorPlane(env))return null;
    const runtime=reviewed.selectRuntime(env);
    if(!runtime)return null;
    const authority=createD1WatchMomentAuthority(env,withProjectWatchReleaseAuthority(runtime,catalog(env)));
    return authority?.verifyBrokerEnvelope.bind(authority)??null;
   }catch{return null;}
  },
  /** For the reviewed broker only: an authenticated D1 routing hint with
   * no claim of recipient admission or cross-isolate currentness. */
  brokerRoutePreflight(env:ServingEnv) {
   if(!reviewed)return null;
   try {
    if(!reviewed.selectOperatorPlane(env)||!reviewed.selectRuntime(env))return null;
    return createWatchBrokerRoutePreflight(env);
   }catch{return null;}
  },
  releaseIntake(env:ServingEnv) {
   if(!reviewed)return null;
   try{return catalog(env).admitWatchTestFlight;}catch{return null;}
  },
 });
}

const closed=createReviewedWatchProductionAssembly();
export class WatchMomentRpc extends closed.WatchMomentRpc {}
export class WatchMomentOwner extends closed.WatchMomentDO {}
export default {async fetch(){return new Response(null,{status:404,headers:{"cache-control":"no-store"}});}};

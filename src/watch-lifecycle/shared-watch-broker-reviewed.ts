/** Protected composition of the actual enrolled-machine verifier and the private broker replay actor. */
import {createReviewedWatchProductionAssembly,type ReviewedWatchServingAuthority} from "./shared-watch-reviewed-assembly";
import {createSharedWatchProjectBrokerWorker} from "./shared-watch-machine-broker";
import {createWatchBrokerReplayBinding} from "./shared-watch-broker-replay";

type Assembly=ReturnType<typeof createReviewedWatchProductionAssembly>;
type Environment=Parameters<Assembly["brokerVerification"]>[0]&{
 WATCH_MACHINE_BROKER_REPLAY?:Parameters<typeof createWatchBrokerReplayBinding>[0];
};
interface Review {
 readonly authority:Readonly<ReviewedWatchServingAuthority>;
 selectBridge(env:Environment):Readonly<{
  endpoint:string;edgeEndpoint:string;
  accessIdentity(signal:AbortSignal):Promise<Readonly<{clientId:string;clientSecret:string}>|null>;
  fetchEdge:typeof fetch;
  assertCurrent():void;
 }>|null;
}
export function createReviewedWatchBrokerWorker(review?:Readonly<Review>) {
 const authority=createReviewedWatchProductionAssembly(review?.authority);
 return createSharedWatchProjectBrokerWorker((env:Environment)=>{
  if(!review)return null;
  const bridge=review.selectBridge(env);
  const verify=bridge&&authority.brokerVerification(env);
  const replay=createWatchBrokerReplayBinding(env.WATCH_MACHINE_BROKER_REPLAY);
  if(!bridge||!verify||!replay)return null;
  return {endpoint:bridge.endpoint,edgeEndpoint:bridge.edgeEndpoint,verify,replay,
   accessIdentity:bridge.accessIdentity.bind(bridge),fetchEdge:bridge.fetchEdge.bind(bridge),
   assertCurrent:bridge.assertCurrent.bind(bridge)};
 });
}
export {WatchMachineBrokerReplayActor} from "./shared-watch-broker-replay";
export default createReviewedWatchBrokerWorker();

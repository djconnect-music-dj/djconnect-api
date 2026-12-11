/** Protected broker transport and replay composition. The receiving actor alone authorizes effects. */
import {createReviewedWatchProductionAssembly,type ReviewedWatchServingAuthority} from "./shared-watch-reviewed-assembly";
import {createSharedWatchProjectBrokerWorker} from "./shared-watch-machine-broker";
import {createWatchBrokerReplayBinding} from "./shared-watch-broker-replay";

type Assembly=ReturnType<typeof createReviewedWatchProductionAssembly>;
type Environment=Parameters<Assembly["brokerRoutePreflight"]>[0]&{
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
  const prepareRoute=bridge&&authority.brokerRoutePreflight(env);
  const replay=createWatchBrokerReplayBinding(env.WATCH_MACHINE_BROKER_REPLAY);
  if(!bridge||!prepareRoute||!replay)return null;
  return {endpoint:bridge.endpoint,edgeEndpoint:bridge.edgeEndpoint,prepareRoute,replay,
   accessIdentity:bridge.accessIdentity.bind(bridge),fetchEdge:bridge.fetchEdge.bind(bridge),
   assertCurrent:bridge.assertCurrent.bind(bridge)};
 });
}
export {WatchMachineBrokerReplayActor} from "./shared-watch-broker-replay";
export default createReviewedWatchBrokerWorker();

import {WorkerEntrypoint} from "cloudflare:workers";
import {createWatchEdgeCustodian} from "./shared-watch-edge-custody";

interface PrivateCustodyEnvironment {
 WATCH_MACHINE_EDGE_LEASE_SIGNER_SPKI?:string;
 WATCH_MACHINE_EDGE_PERMIT_SOURCE?:Parameters<typeof createWatchEdgeCustodian>[1];
}

/** No HTTP endpoint. The signed lease publisher is an independent trusted service. */
export class WatchEdgeCustodian extends WorkerEntrypoint<PrivateCustodyEnvironment> {
 private reader() {
  return createWatchEdgeCustodian(this.env.WATCH_MACHINE_EDGE_LEASE_SIGNER_SPKI,this.env.WATCH_MACHINE_EDGE_PERMIT_SOURCE);
 }
 readWatchEdgePermit(){return this.reader().readWatchEdgePermit();}
 readWatchEdgeAccessKey(generation:string,kid:string){return this.reader().readWatchEdgeAccessKey(generation,kid);}
}

export default {fetch(){return new Response(null,{status:404,headers:{"cache-control":"no-store"}});}};

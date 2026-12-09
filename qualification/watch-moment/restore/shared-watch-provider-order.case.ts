import {env,runInDurableObject} from "cloudflare:test";
import {expect,it,vi} from "vitest";
import {sha256Hex} from "../../../src/crypto";
import {openSharedWatchProviderOrder} from "../../../src/watch-lifecycle/shared-watch-provider-order";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";

const token="a".repeat(64), nonceSha256="b".repeat(64);
const url="https://api.sandbox.push.apple.com/3/device/"+token;
const init=()=>({method:"POST",redirect:"manual" as const,signal:new AbortController().signal,
 headers:{"apns-topic":"dev.djconnect.ios.watch","apns-push-type":"alert"}});

async function fixture(suffix:string,run:(actor:DurableObjectState,namespace:DurableObjectNamespace,coord:{
 scope:{installation:string;receiver:string;incarnation:string;epoch:number;key_fingerprint:string};
 registration:string;tokenSha256:string;nonceSha256:string;realm:"sandbox";
})=>Promise<void>){
 const namespace=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const scope={installation:"provider-order-"+suffix,receiver:"watch-receiver",incarnation:"pair-1",epoch:1,key_fingerprint:"c".repeat(64)};
 const coord={scope,registration:"reg-exact",tokenSha256:await sha256Hex(token),nonceSha256,realm:"sandbox" as const};
 const stub=namespace.get(namespace.idFromName((await watchRestoreActorName(scope))!));
 await runInDurableObject(stub,(_instance,actor)=>run(actor,namespace,coord));
}
it("orders pre-existing schedules and new egress in the same actor across provider retirement",()=>fixture("race",async(actor,ns,coord)=>{
 const [first,queued]=await Promise.all([openSharedWatchProviderOrder(actor,ns,coord),openSharedWatchProviderOrder(actor,ns,coord)]);
 first!.assertUnblocked();queued!.assertUnblocked(); // previously scheduled old lease
 let unblock!:(result:Response)=>void, markEntered!:()=>void;
 const scheduled=new Promise<Response>(resolve=>{unblock=resolve;});
 const entered=new Promise<void>(resolve=>{markEntered=resolve;});
 const provider=vi.fn(async()=>{markEntered();return scheduled;});
 const p=first!.wrap(provider,()=>{})(url,init());
 await entered;
 await expect(queued!.wrap(provider,()=>{})(url,init())).rejects.toThrow("watch_provider_order_unavailable");
 expect(provider).toHaveBeenCalledOnce();
 unblock(Response.json({reason:"BadDeviceToken",opaque:"not-stored"},{status:400}));
 const response=await p;
 expect(await response.json()).toMatchObject({reason:"BadDeviceToken"});
 const reopened=(await openSharedWatchProviderOrder(actor,ns,coord))!;
 expect(()=>reopened.assertUnblocked()).toThrow();
 await expect(queued!.wrap(provider,()=>{})(url,init())).rejects.toThrow();
 expect(provider).toHaveBeenCalledOnce();
 const persisted=actor.storage.sql.exec("SELECT state FROM shared_watch_provider_order_v1").one();
 expect(persisted.state).toBe("negative");
 const newRow=(await openSharedWatchProviderOrder(actor,ns,{...coord,nonceSha256:"d".repeat(64)}))!;
 expect(()=>newRow.assertUnblocked()).not.toThrow(); // positive admission remains someone else's exact proof
}));
it("retains ambiguous provider result or loss across a re-open and rejects moved egress",()=>fixture("unknown",async(actor,ns,coord)=>{
 const lane=(await openSharedWatchProviderOrder(actor,ns,coord))!;
 const provider=vi.fn(async()=>new Response("invalid non-JSON result",{status:400}));
 const send=lane.wrap(provider,()=>{});
 await expect(send(url.replace("api.sandbox","api"),init())).rejects.toThrow();
 await expect(send(url.replace(token,"e".repeat(64)),init())).rejects.toThrow();
 expect(provider).not.toHaveBeenCalled();
 await expect(send(url,init())).rejects.toThrow();
 expect(provider).toHaveBeenCalledOnce();
 expect(()=>(lane.assertUnblocked())).toThrow();
 const reopened=(await openSharedWatchProviderOrder(actor,ns,coord))!;
 expect(()=>reopened.assertUnblocked()).toThrow();
 expect(await openSharedWatchProviderOrder(actor,ns,{...coord,scope:{...coord.scope,installation:"moved-install"}})).toBeNull();
}));
it("retirement before egress wins without invoking APNs; ordinary accepted attempts release their slot",()=>fixture("before-send",async(actor,ns,coord)=>{
 const lane=(await openSharedWatchProviderOrder(actor,ns,coord))!;
 const provider=vi.fn(async()=>new Response(null,{status:200}));
 let checks=0;
 const action=lane.wrap(provider,()=>{if(++checks===2)throw Error("actual actor authorization retired");});
 await expect(action(url,init())).rejects.toThrow("actual actor authorization retired");
 expect(provider).not.toHaveBeenCalled();
 expect(()=>lane.assertUnblocked()).not.toThrow();
 expect((await lane.wrap(provider,()=>{})(url,init())).status).toBe(200);
 expect(provider).toHaveBeenCalledOnce();
 expect(()=>lane.assertUnblocked()).not.toThrow();
}));

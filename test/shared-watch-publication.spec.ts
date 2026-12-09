import {expect, it, vi} from "vitest";
import {createSharedWatchPublication} from "../src/watch-lifecycle/protected-shared-watch-publication";
import {VERSION} from "../src/watch-moment/wire";

const behavior=vi.hoisted(()=>({lease:true,off:false,rotated:false,removeDuringSend:false,transitioned:false,providerNegative:false,marker:"current",dispatch:vi.fn(),egress:vi.fn()}));
vi.mock("../src/watch-lifecycle/shared-watch-registration-transition",()=>({
  captureSharedWatchRegistrationNegativeFence:async()=>()=>{if(behavior.transitioned) throw Error("synthetic signed transition");},
}));
vi.mock("../src/watch-lifecycle/shared-watch-provider-order",()=>({
  openSharedWatchProviderOrder:async()=>({
    assertUnblocked(){if(behavior.providerNegative)throw Error("latched provider negative");},
    wrap(provider:typeof fetch, guard:()=>void){return (...args:Parameters<typeof fetch>)=>{guard();return provider(...args);};},
  }),
}));
vi.mock("../src/watch-lifecycle/shared-watch-admission-journal",()=>({
  openSharedWatchAdmissionJournal:async()=>({guard:()=>behavior.lease?()=>{
    if(behavior.off) throw Error("synthetic signed OFF");
  }:null}),
}));
vi.mock("../src/watch-lifecycle/protected-moment-dispatcher",async(importOriginal)=>{
  const real=await importOriginal<typeof import("../src/watch-lifecycle/protected-moment-dispatcher")>();
  return {...real,createProtectedWatchMomentActorDispatcher:vi.fn((config)=>{
    return {async watchMoment(_proof:unknown,action:string){
      behavior.dispatch(action);
      if(action==="publication_dispatch") {
        if(behavior.removeDuringSend) behavior.rotated=true;
        await config.providerFetch("https://api.sandbox.push.apple.com/3/device/fixture");
      }
      return Response.json({state:"fixture_only"});
    }};
  })};
});

it("closed eligibility and causal APNs guards with two distinct installation identities",async()=>{
  const make=(installation:string,device:string,realm:"sandbox"|"production")=>({
    scope:{installation,receiver:"own-receiver",incarnation:"own-incarnation",epoch:1,key_fingerprint:"a".repeat(64)},
    credentialId:"credential-"+installation,machineGeneration:1,deviceId:device,realm,releaseReceiptSha256:"b".repeat(64),
  });
  const a=make("install-a","djconnect-watchos-AB1234CD5678","sandbox");
  const b=make("install-b","djconnect-watchos-BA4321DC8765","production");
  const owner="c".repeat(64);
  const event={version:VERSION,event_type:"dj_moment_published", event_id:"event",session_id:"session",moment_id:"moment",
    ha_install_id:a.scope.installation,ha_user_hash:owner,device_id:a.deviceId,locale:"nl",
    created_at_ms:Date.now()-1,expires_at_ms:Date.now()+10000};
  const command=JSON.stringify({event,challenge:"A".repeat(43),signature:"A".repeat(86)});
  let pin=a, enabled=true, absentTokenFence=false;
  const settings={
    assertEnabled(){if(!enabled) throw Error("reviewed rollout disabled");},
    authority:{
      namespace:{},
      async verifyOutbound(_proof:string,intent:object){return {...intent,installation:a.scope.installation,credentialId:a.credentialId,
        machineGeneration:1,submitBeforeMs:Date.now()+5000,assertCurrent(){}};},
      async selectCurrent(_verified:unknown,intent:object){return {pinned:pin,admission:{...intent,scope:pin.scope,credentialId:pin.credentialId,
        deviceId:pin.deviceId,haUserHash:owner,submitBeforeMs:Date.now()+4000,assertCurrent(){},
        corePair:{pair_binding:"a".repeat(64),pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"c".repeat(32)},
        selection:{consent_generation:"a".repeat(64),registration_id:"fixture",apns_token_sha256:"d".repeat(64),
          apns_environment:pin.realm,protected_release_receipt_sha256:pin.releaseReceiptSha256},
      }};},
      actorConfig(){return {env:{DB:{prepare(query:string){
        expect(query).toContain("p.pending_invalidation=0");
        expect(query).toContain("r.apns_token_nonce=p.nonce");
        return {bind:()=>({first:async()=>behavior.marker==="current"?{nonce:"opaque"}:null})};
      }}},installation:pin.scope.installation,release:{platform:"watchos",
        distribution:pin.realm==="sandbox"?"development":"testflight",apns_environment:pin.realm,
        protected_release_receipt_sha256:pin.releaseReceiptSha256}};},
    },
    captureRegistrationFence(_admitted:unknown,nonceSha256:string){
      expect(nonceSha256).toMatch(/^[a-f0-9]{64}$/); expect(nonceSha256).not.toBe("opaque");
      return absentTokenFence?null:()=>{if(behavior.rotated)throw Error("rotated");};
    },
    async providerFetch(){behavior.egress();return new Response(null,{status:200});},
  } as unknown as NonNullable<Parameters<typeof createSharedWatchPublication>[0]>;
  const actor={} as DurableObjectState;
  expect((await createSharedWatchPublication()(actor,"fixture","publication_dispatch",command)).status).toBe(403);
  const submit=createSharedWatchPublication(settings);
  const send=(wire=command)=>submit(actor,"fixture","publication_dispatch",wire);
  enabled=false;expect((await send()).status).toBe(403);enabled=true;
  pin=b;expect((await send()).status).toBe(403);pin=a;
  absentTokenFence=true;expect((await send()).status).toBe(403);absentTokenFence=false;
  behavior.providerNegative=true;expect((await send()).status).toBe(403);behavior.providerNegative=false;
  behavior.marker="missing";expect((await send()).status).toBe(403);
  behavior.marker="pending";expect((await send()).status).toBe(403);behavior.marker="current";
  behavior.transitioned=true;expect((await send()).status).toBe(403);behavior.transitioned=false;
  behavior.off=true;expect((await send()).status).toBe(403);behavior.off=false;
  expect((await send(JSON.stringify({event:{...event,private_dj_text:"not permitted"},challenge:"A".repeat(43),signature:"A".repeat(86)}))).status).toBe(403);
  expect(behavior.dispatch).not.toHaveBeenCalled();
  expect((await submit(actor,"fixture","publication_challenge",JSON.stringify(event))).status).toBe(200);
  expect(behavior.egress).not.toHaveBeenCalled();
  expect((await send()).status).toBe(200);
  expect(behavior.egress).toHaveBeenCalledOnce();
  behavior.removeDuringSend=true;
  expect((await send()).status).toBe(503);
  expect(behavior.egress).toHaveBeenCalledOnce();
});

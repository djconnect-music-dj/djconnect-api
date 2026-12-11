import {expect,it} from "vitest";
import {createWatchCommissioningContract} from "../src/watch-lifecycle/shared-watch-commissioning-contract";
it("requires both independently pinned witnesses for the same disabled baseline and once-only operation",async()=>{
 const access={issuer:"https://team.cloudflareaccess.com",audience:"a".repeat(64),serviceIdentity:"b".repeat(32)+".access",rpcService:"djc-watch-machine-authority"};
 const config={access,operatorKeyHash:"c".repeat(64),restoreKeyHash:"d".repeat(64)};
 const coord={installation:"ha-a",receiver:"watch-a",incarnation:"restore-a",restoreEpoch:3,ownerHash:"e".repeat(64),requestHash:"f".repeat(64),operationId:"operation-1"};
 const time=()=>({issuedMs:Date.now()-1,expiresMs:Date.now()+10_000});
 let calls=0;
 const ports={verifyAccess:async()=>({...access,...time()}),verifyOperatorWitness:async()=>({...coord,...time(),issuerKeyHash:config.operatorKeyHash}),
 verifyRestoreWitness:async()=>({...coord,...time(),issuerKeyHash:config.restoreKeyHash}),
 consumeDisabledBaseline:async()=>++calls===1?"enrolled_non_delivery" as const:"denied" as const};
 const signal=new AbortController().signal;
 expect(createWatchCommissioningContract()).toBe(null);
 expect(createWatchCommissioningContract({...config,restoreKeyHash:config.operatorKeyHash},ports)).toBe(null);
 for(const wrong of [{installation:"ha-b"},{restoreEpoch:4},{expiresMs:1},{issuerKeyHash:config.operatorKeyHash}]){
  const adapter=createWatchCommissioningContract(config,{...ports,verifyRestoreWitness:async()=>({...await ports.verifyRestoreWitness(),...wrong})})!;
  expect(await adapter(coord,signal)).toBe("denied");
 }
 const wrongAccess=createWatchCommissioningContract(config,{...ports,verifyAccess:async()=>({...await ports.verifyAccess(),issuer:"https://other.cloudflareaccess.com"})})!;
 expect(await wrongAccess(coord,signal)).toBe("denied");
 expect(calls).toBe(0);
 const adapter=createWatchCommissioningContract(config,ports)!;
 expect(await adapter(coord,signal)).toBe("enrolled_non_delivery");
 expect(await adapter(coord,signal)).toBe("denied");
 expect(calls).toBe(2);
});

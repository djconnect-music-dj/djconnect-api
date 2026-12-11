import {expect,it} from "vitest";
import {matchesOrdinaryWatchPendingAnchor} from "../src/watch-lifecycle/shared-watch-ordinary-pending-anchor";
it("classifies only a matching non-delivery acknowledged write, never an ACK alone",()=>{
 const row={registrationId:"reg",installationId:"ha-a",userHash:"a".repeat(64),deviceId:"djconnect-watchos-Abc123Def456",
 tokenHash:"b".repeat(64),realm:"production" as const,topic:"watch",writeNonce:"exact-write",clientType:"watchos",categoriesJSON:"[]",
 disabled:0,invalid:0,receiptVersion:1,hasCurrentRevocation:false,hasRestoredMomentsRole:false};
 const host={...row,credentialId:"cred-a",pairBinding:"c".repeat(64),profileBinding:"d".repeat(32),
 pairGeneration:"bc8083f7-ad36-441a-8d15-f4976c549133",machineGeneration:5};
 const credential={id:"cred-a",installationId:"ha-a"};
 expect(matchesOrdinaryWatchPendingAnchor(row,host,credential,"watch")).toBe(true);
 expect(matchesOrdinaryWatchPendingAnchor(row,null,credential,"watch")).toBe(false);
 for(const mismatch of [{installationId:"ha-b"},{userHash:"d".repeat(64)},{credentialId:"cred-b"},{writeNonce:"new-write"},{tokenHash:"e".repeat(64)},{pairBinding:""},{machineGeneration:0}]){
  expect(matchesOrdinaryWatchPendingAnchor(row,{...host,...mismatch},credential,"watch")).toBe(false);
 }
 for(const changed of [{categoriesJSON:'["ASK_DJ"]'},{hasRestoredMomentsRole:true},{hasCurrentRevocation:true},{receiptVersion:0},{invalid:1},{disabled:1}]){
  expect(matchesOrdinaryWatchPendingAnchor({...row,...changed},host,credential,"watch")).toBe(false);
 }
});

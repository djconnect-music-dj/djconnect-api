import {expect,it,vi} from "vitest";
import {projectMacMeasurement,NativeAppleProofRejected} from "../coordinator/host-app-wake-receiving/native-apple-evidence.mjs";
import {projectMacWidgetApplePolicy as policy} from "../src/native-push/project-widget-role";
import {createWidgetFirstKeyAppleVerifier} from "../src/native-push/first-key-apple";

const hash="apple_cd_hash_hash_01",kind="apple_cd_hash_type_01",category="apple_validation_category_01";
function properties(){
 return new Map<string,unknown>([[hash,new Uint8Array(32).fill(0xab)],[kind,Uint8Array.of(2)],[category,Uint8Array.of(3,0,0,0)]]);
}
it("reads the complete SHA256 CodeDirectory measurement only for the Mac widget profile",()=>{
 expect(projectMacMeasurement(properties(),policy)).toBe("ab".repeat(32));
 for(const patch of [{app_identifier:"ZEML4LPXH4.dev.djconnect.ios"},{app_attest_environment:"development"},
  {launch_validation_category_b64:"AgAAAA=="},{profile:"other"}]){
  expect(()=>projectMacMeasurement(properties(),{...policy,...patch})).toThrow(NativeAppleProofRejected);
 }
});
it("denies ambiguous, partial and untyped properties",()=>{
 for(const [key,value] of [[hash,new Uint8Array(20)],[hash,new Uint8Array(33)],[hash,"ab".repeat(32)],
  [kind,2],[kind,Uint8Array.of(1)],[kind,Uint8Array.of(2,0)],[category,Uint8Array.of(2,0,0,0)],
  ["apple_bundle_version_01","40630"],["extra",true]] as const){
  expect(()=>projectMacMeasurement(properties().set(key,value),policy)).toThrow(NativeAppleProofRejected);
 }
 for(const key of properties().keys()){
  const fields=properties();fields.delete(key);
  expect(()=>projectMacMeasurement(fields,policy)).toThrow(NativeAppleProofRejected);
 }
});
it("does not consult the release catalogue for unverified input",async()=>{
 const resolve=vi.fn(async()=>"40630");
 const verify=createWidgetFirstKeyAppleVerifier(policy,undefined,true,resolve);
 const result=await verify(Uint8Array.of(1),"invalid",Uint8Array.of(1),Date.now()+10000,new AbortController().signal);
 expect(result).toBe(false);
 expect(resolve).not.toHaveBeenCalled();
});

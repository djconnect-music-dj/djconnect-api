import {env} from "cloudflare:test";
import {afterEach,beforeAll,expect,it,vi} from "vitest";
import schema from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import {readNativeWatchMomentProjectRelease,readProjectPrivateActivityPlayback,readProjectReleaseMembership,
 type VerifiedProjectReleaseLookup} from "../src/native-push/project-release-catalog";

const pin="1".repeat(64), sig=()=>new AbortController().signal;
const build="790071", ios="dev.djconnect.ios", mac="dev.djconnect.mac", watch="dev.djconnect.ios.watch";
const roles: VerifiedProjectReleaseLookup[] = [
 {profile:"macos_internal",platform:"macos",bundleId:mac,signedBuild:build,role:"ask_dj",apnsEnvironment:"sandbox",appAttestEnvironment:"production"},
 {profile:"macos_internal",platform:"macos",bundleId:mac,signedBuild:build,role:"moments",apnsEnvironment:"sandbox",appAttestEnvironment:"production"},
 {profile:"macos_widget_internal",platform:"macos",bundleId:mac,signedBuild:build,role:"widgetkit",apnsEnvironment:"sandbox",appAttestEnvironment:"production"},
 {profile:"ios_widget_testflight",platform:"ios",bundleId:ios,signedBuild:build,role:"widgetkit",apnsEnvironment:"production",appAttestEnvironment:"production"},
 {profile:"ios_widget_testflight",platform:"ipados",bundleId:ios,signedBuild:build,role:"widgetkit",apnsEnvironment:"production",appAttestEnvironment:"production"},
 {profile:"watch_widget_testflight",platform:"watchos",bundleId:watch,signedBuild:build,role:"watch_smart_stack",apnsEnvironment:"production",appAttestEnvironment:"production"},
];
beforeAll(async()=>{
 for(const s of schema.replace(/^--.*$/gm,"").split(";").map(x=>x.trim()).filter(Boolean)) await env.DB.prepare(s).run();
});
afterEach(()=>vi.restoreAllMocks());

it("a configured-format protected authority with an empty catalogue cannot qualify any future Apple sender",async()=>{
 const fetch=vi.spyOn(globalThis,"fetch").mockImplementation(async()=>{ throw Error("unexpected provider egress"); });
 expect(await env.DB.prepare("SELECT count(*) AS n FROM apple_project_push_releases").first()).toEqual({n:0});
 for(const input of roles){
  await expect(readProjectReleaseMembership(env.DB,input,sig(),pin)).rejects.toThrow();
  for(const changed of [{apnsEnvironment:input.apnsEnvironment==="sandbox"?"production":"sandbox"},
    {bundleId:"dev.djconnect.foreign"},{signedBuild:"899991"},{role:"unrelated"}]){
   await expect(readProjectReleaseMembership(env.DB,{...input,...changed},sig(),pin)).rejects.toThrow();
  }
 }
 const expected={source:"a".repeat(40),artifact:"b".repeat(64),executable:"c".repeat(64),deadline:Date.now()+50_000};
 for(const platform of ["ios","ipados"]) for(const apnsEnvironment of ["sandbox","production"]){
  await expect(readProjectPrivateActivityPlayback(env.DB,{platform,signedBuild:build,apnsEnvironment},pin,expected,sig())).rejects.toThrow();
 }
 await expect(readNativeWatchMomentProjectRelease(env.DB,pin,"4".repeat(64),sig())).rejects.toThrow();
 expect(fetch).not.toHaveBeenCalled();
 expect(await env.DB.prepare("SELECT count(*) AS n FROM apple_project_push_releases").first()).toEqual({n:0});
});

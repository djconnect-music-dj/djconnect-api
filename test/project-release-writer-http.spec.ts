import {env} from "cloudflare:test";
import {expect, it} from "vitest";
import schema from "../migrations/0040_apple_project_push_release_catalog.sql?raw";
import {sha256Hex} from "../src/crypto";
import {canonical} from "../src/surface-push/wire";
import {createProjectCatalogWriterHttp} from "../src/native-push/project-release-writer-http";
import {readProjectReleaseMembership} from "../src/native-push/project-release-catalog";

it("admits different builds through one database-bound port with atomic and revoked-batch fencing",async()=>{
 for(const statement of schema.replace(/^--.*$/gm,"").split(";").map(s=>s.trim()).filter(Boolean)) {
  await env.DB.prepare(statement).run();
 }
 const endpoint="https://writer.fixture.invalid/v1/apple-project-release-catalog";
 const authority="9".repeat(64);
 const provenance_digest="a".repeat(64);
 let enabled=false;
 let authorization="";
 const handle=createProjectCatalogWriterHttp(env.DB,authority,endpoint,()=>enabled,async(token,raw)=>
  token===authorization && raw.length>0 ? {current:()=>enabled} : null);
 const call=(value: unknown,token="fixture-token")=>handle(new Request(endpoint,{method:"POST",
  headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:canonical(value)}));
 const common={schema_version:1,kind:"apple_project_push_release_v1",platform:"ipados",bundle_id:"dev.djconnect.ios",
  team_id:"ZEML4LPXH4",source_sha:"b".repeat(40),signed_artifact_sha256:"c".repeat(64),
  signed_executable_sha256:"d".repeat(64),expires_at_ms:Date.now()+60_000,app_attest_environment:"development",
  apns_environment:"sandbox",distribution:"development",artifact_format:"djconnect-signed-app-tree-v1",
  app_attest_signing_shape:"development"};
 const makeRows=(build:string)=>[
  {descriptor:canonical({...common,build,profile:"ios_internal",roles:["ask_dj","moments"]}),provenance_digest},
  {descriptor:canonical({...common,build,profile:"ios_widget_internal",roles:["widgetkit"],
   extension_bundle_id:"dev.djconnect.ios.track-insight-widget",extension_executable_sha256:"e".repeat(64)}),provenance_digest},
 ];
 const first=makeRows("8721004");
 const second=makeRows("9652009");
 const payload=(rows:typeof first)=>({operation:"commit",authority,rows});
 expect((await call(payload(first))).status).toBe(404);
 enabled=true;
 expect((await call(payload(first))).status).toBe(403);
 authorization="fixture-token";
 expect((await call({operation:"commit",authority,rows:first,sql:"SELECT 1"})).status).toBe(400);
 expect((await call(payload(first))).status).toBe(200);
 expect((await call(payload(first))).status).toBe(200);
 expect((await call(payload(second))).status).toBe(200);
 const digests=await Promise.all(second.map(row=>sha256Hex(row.descriptor)));
 const reply=await call({operation:"readback",authority,digests});
 expect(reply.status).toBe(200);
 expect(await reply.json()).toEqual({results:digests.sort().map(descriptor_digest=>({descriptor_digest}))});
 const membership=await readProjectReleaseMembership(env.DB,{profile:"ios_widget_internal",platform:"ipados",
  bundleId:"dev.djconnect.ios",signedBuild:"9652009",role:"widgetkit",apnsEnvironment:"sandbox",
  appAttestEnvironment:"development"},new AbortController().signal,authority);
 expect(membership.descriptorDigest).toBe(await sha256Hex(second[1].descriptor));
 const third=makeRows("3333333");
 const conflicting={...first[1],descriptor:canonical({...JSON.parse(first[1].descriptor),extension_executable_sha256:"f".repeat(64)})};
 expect((await call(payload([third[0],conflicting]))).status).toBe(503);
 expect(await env.DB.prepare("SELECT count(*) AS n FROM apple_project_push_releases").first()).toEqual({n:4});
 // Reject conflicts both against stored roles and within one atomic batch.
 const iphoneWidget=(row: typeof first[number], extra: Record<string,string> = {})=>({...row,
  descriptor:canonical({...JSON.parse(row.descriptor),platform:"ios",...extra})});
 const competingExtension={extension_executable_sha256:"f".repeat(64)};
 expect((await call(payload([iphoneWidget(first[1],competingExtension)]))).status).toBe(503);
 expect((await call(payload([third[1],iphoneWidget(third[1],competingExtension)]))).status).toBe(503);
 expect(await env.DB.prepare("SELECT count(*) AS n FROM apple_project_push_releases").first()).toEqual({n:4});
 // One universal signed binary stays usable under both platform selectors.
 expect((await call(payload([iphoneWidget(first[1])]))).status).toBe(200);
 for(const platform of ["ios","ipados"] as const){
  const shared=await readProjectReleaseMembership(env.DB,{profile:"ios_widget_internal",platform,
   bundleId:"dev.djconnect.ios",signedBuild:"8721004",role:"widgetkit",apnsEnvironment:"sandbox",
   appAttestEnvironment:"development"},new AbortController().signal,authority);
  expect(shared.descriptorDigest).toMatch(/^[a-f0-9]{64}$/);
 }
 await env.DB.prepare("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)").bind(authority).run();
 expect((await call(payload(third))).status).toBe(503);
 const denied=await call({operation:"readback",authority,digests});
 expect(await denied.json()).toEqual({results:[]});
 expect(await env.DB.prepare("SELECT count(*) AS n FROM apple_project_push_releases").first()).toEqual({n:5});
});

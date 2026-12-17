import {describe, expect, it} from "vitest";
import {base64Url} from "../src/crypto";
import {projectCatalogAudience, verifyProjectCatalogWriter} from "../src/native-push/project-release-writer-oidc";

const encode = new TextEncoder();
const now = 1_798_000_000_000;
const body = '{"operation":"readback","digests":[]}';

describe("project release catalog publisher identity", () => {
 it("binds a signed workflow token to exact protected scope and request bytes", async () => {
  const pair = await crypto.subtle.generateKey({
   name:"RSASSA-PKCS1-v1_5",modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256",
  },false,["sign","verify"]);
  const when = now / 1000;
  const claims = {
   iss:"https://token.actions.githubusercontent.com",aud:await projectCatalogAudience(body),
   sub:"repo:djconnect-music-dj/djconnect-api:environment:host-wake-distribution-catalog-production",
   repository:"djconnect-music-dj/djconnect-api",repository_id:"1275206655",repository_owner_id:"354616622",
   environment:"host-wake-distribution-catalog-production",workflow_ref:"djconnect-music-dj/djconnect-api/.github/workflows/ingest-project-release.yml@refs/heads/main",
   ref:"refs/heads/main",ref_type:"branch",ref_protected:"true",runner_environment:"github-hosted",
   event_name:"schedule",workflow_sha:"a".repeat(40),sha:"a".repeat(40),run_id:"1234567",
   iat:when-1,nbf:when-1,exp:when+90,
  };
  async function signed(changes = {}) {
   const segments = [base64Url(JSON.stringify({alg:"RS256",kid:"github-test"})),base64Url(JSON.stringify({...claims,...changes}))];
   const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5",pair.privateKey,encode.encode(segments.join(".")));
   return [...segments,base64Url(signature)].join(".");
  }
  let wall = now;
  const abort = new AbortController();
  const resolve = async (kid: string) => kid === "github-test" ? pair.publicKey : null;
  const verify = (token: string, value = body) => verifyProjectCatalogWriter(token,value,abort.signal,resolve,() => wall);
  const genuine = await signed();
  const verified = await verify(genuine);
  expect(verified?.current()).toBe(true);
  expect(await verify(genuine,body + " ")).toBeNull();
  const parts = genuine.split(".");
  parts[1] = base64Url(JSON.stringify({...claims,run_id:"1234568"}));
  expect(await verify(parts.join("."))).toBeNull();
  for (const change of [
   {repository_id:"1"}, {repository_owner_id:"1"}, {environment:"another"}, {sub:"repo:forged"}, {ref_protected:"false"},
   {workflow_ref:claims.workflow_ref.replace("ingest-project-release","other")}, {event_name:"pull_request"},
   {ref:"refs/tags/main"}, {runner_environment:"self-hosted"}, {nbf:when+1}, {exp:when+601},
  ]) expect(await verify(await signed(change))).toBeNull();
  wall += 90_000;
  expect(verified?.current()).toBe(false);
  expect(await verify(genuine)).toBeNull();
 });
});

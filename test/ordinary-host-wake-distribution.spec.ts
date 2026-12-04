import {env} from "cloudflare:test";
import {beforeAll,beforeEach,describe,expect,it} from "vitest";
import schema from "../migrations/0026_ordinary_host_wake_distributions.sql?raw";
import {base64Encode,sha256Hex} from "../src/crypto";
import {canonical} from "../src/surface-push/wire";
import {selectOrdinaryProviderFamily,selectOrdinarySignedDistribution} from "../src/host-wake-receiving/ordinary-distribution";

const team = "ZEML4LPXH4";
const bundle = "dev.djconnect.ios";
const build = "40677";
const witness = (platform: "ios" | "ipados", apns_environment: "sandbox" | "production", assertedBundleVersion = build) => ({
 original:{version:1 as const,transport_operation_id:"transport",operation_id:"consent",platform,apns_environment,
  consent_generation:"generation",session_binding_sha256:"a".repeat(64),original_authorize_request_sha256:"b".repeat(64),
  issued_at_ms:Date.now(),expires_at_ms:Date.now()+5000},
 credentialID:"fixture-credential",installationID:"fixture-install",pairingGeneration:"fixture-pair",assertionCounter:1,
 scopeDigest:"c".repeat(64),assertedBundleVersion,expiresAt:Date.now()+3000,
});

async function retainedRelease(environment: "sandbox" | "production", families: number[], options: {source?:string;run?:string} = {}) {
 const distribution = environment === "sandbox" ? "development" : "testflight";
 const entitlement = environment === "sandbox" ? "development" : "production";
 const candidate = options.source ?? "d".repeat(40), artifact = "e".repeat(64);
 const payload = {schema_version:1,kind:"ordinary_host_wake_signed_distribution_v1",signed_bundle_id:bundle,
  signed_bundle_build:build,signed_team_id:team,candidate_sha:candidate,signed_artifact_sha256:artifact,
  distribution,aps_environment_entitlement:entitlement,app_attest_environment_entitlement:entitlement,device_families:families};
 const body = canonical(payload), digest = await sha256Hex(body);
 await env.DB.prepare(`INSERT INTO ordinary_host_wake_distributions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)`)
  .bind(options.run ?? "1001","1",candidate,bundle,build,team,distribution,environment,artifact,digest,body,
   Number(families.includes(1)),Number(families.includes(2))).run();
}

describe("Ordinary Host Wake distribution selection from protected local catalog", () => {
 beforeAll(async () => {
  for (const statement of schema.replace(/^--.*$/gm,"").split(";").map(part => part.trim()).filter(Boolean))
   await env.DB.prepare(statement).run();
 });
 beforeEach(async () => { await env.DB.prepare("DELETE FROM ordinary_host_wake_distributions").run(); });

 it("selects a distribution per actual asserted build, environment and platform without GitHub access",async () => {
  await retainedRelease("sandbox",[1,2],{run:"1001"});
  await retainedRelease("production",[1],{run:"1002"});
  await expect(selectOrdinarySignedDistribution(env.DB,witness("ipados","sandbox"))).resolves.toMatchObject({platform:"ipados",
   environment:"sandbox",distribution:"development",build});
  await expect(selectOrdinarySignedDistribution(env.DB,witness("ios","production"))).resolves.toMatchObject({platform:"ios",
   environment:"production",distribution:"testflight",build});
  await expect(selectOrdinarySignedDistribution(env.DB,witness("ipados","production"))).rejects.toThrow();
  await expect(selectOrdinarySignedDistribution(env.DB,witness("ios","sandbox","40678"))).rejects.toThrow();
 });

 it("fails closed on conflicting source for a signed build and on retired evidence",async () => {
  await retainedRelease("sandbox",[1,2],{run:"1001"});
  await retainedRelease("sandbox",[1,2],{run:"1002",source:"f".repeat(40)});
  await expect(selectOrdinarySignedDistribution(env.DB,witness("ios","sandbox"))).rejects.toThrow();
  await env.DB.prepare("UPDATE ordinary_host_wake_distributions SET retired=1").run();
  await expect(selectOrdinarySignedDistribution(env.DB,witness("ios","sandbox"))).rejects.toThrow();
 });

 it("uses the real signer for the exact authorized provider environment and does not fall back",async () => {
  await retainedRelease("production",[1,2]);
  const release = await selectOrdinarySignedDistribution(env.DB,witness("ios","production"));
  const provider = await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
  const pem = base64Encode(await crypto.subtle.exportKey("pkcs8",provider.privateKey));
  const common = {APNS_TEAM_ID:team,APNS_KEY_ID:"ABCDEFGHIJ",APNS_PRIVATE_KEY:`-----BEGIN PRIVATE KEY-----\n${pem}\n-----END PRIVATE KEY-----`,topic:bundle};
  expect(() => selectOrdinaryProviderFamily(release,{sandbox:{...common,environment:"sandbox"}})).toThrow();
  expect(() => selectOrdinaryProviderFamily(release,{production:{...common,environment:"sandbox"}})).toThrow();
  expect(() => selectOrdinaryProviderFamily(release,{production:{...common,environment:"production",APNS_TEAM_ID:"ABCDEFGHIJ"}})).toThrow();
  const selected = selectOrdinaryProviderFamily(release,{production:{...common,environment:"production"}});
  try { expect((await selected.authorizeProvider()).split(".")).toHaveLength(3); }
  finally { selected.close(); }
 });
});

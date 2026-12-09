import {env} from "cloudflare:test";
import {expect, it, vi} from "vitest";
import sharedDefault, {
  forwardSharedWatchEnrollment, runSharedWatchEnrollment, type SharedWatchEnrollmentActor,
  type SharedWatchEnrollmentAuthority, type VerifiedWatchInstallProof,
} from "../../../src/watch-lifecycle/protected-shared-watch-enrollment";
import {protectedWatchMomentActorRequestSha256, protectedWatchMomentDispatchAudience,
  type ProtectedWatchMomentActorAdmission} from "../../../src/watch-lifecycle/protected-moment-dispatcher";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";

it("one shared relay partitions two installations; expires and revokes each independently", async () => {
  const role = "watch_moment_alert" as const, action = "native_challenge" as const;
  const fingerprint = "a".repeat(64), signedRelease = "d".repeat(64);
  const scope = (installation:string) => ({
    installation, receiver: "same-local-receiver", incarnation: "same-local-incarnation",
    epoch: 1, key_fingerprint: fingerprint,
  });
  const a = scope("proof-installation-a"), b = scope("proof-installation-b");
  const expectedA = await watchRestoreActorName(a), expectedB = await watchRestoreActorName(b);
  expect(expectedA).not.toBe(expectedB);
  const hash = await protectedWatchMomentActorRequestSha256(action, null);
  const intent = {audience:protectedWatchMomentDispatchAudience,role,action,requestSha256:hash};
  const cohort = new Map([
    ["verified-machine-proof-A",{scope:a,credentialId:"auth-install-a",deviceId:"djconnect-watchos-ABCDEF123456",realm:"sandbox" as const}],
    ["verified-machine-proof-B",{scope:b,credentialId:"auth-install-b",deviceId:"djconnect-watchos-FEDCBA654321",realm:"production" as const}],
  ]);
  cohort.set("renewed-machine-proof-A",cohort.get("verified-machine-proof-A")!);
  let cross = false, changeGeneration = false, changeRealm = false, expired = false;
  const blocked = new Set<string>();
  let acceptedGenerationA = 1;
  const contacted:string[] = [];
  const namespace = {
    idFromName: (key:string)=>key,
    get: (key:string)=>({async watchEnrollment() {
      contacted.push(key);
      return Response.json({state:"fixture_received"});
    }}),
  } as unknown as SharedWatchEnrollmentAuthority["namespace"];
  const authority:SharedWatchEnrollmentAuthority = {
    namespace,
    verifyOutbound:vi.fn(async(proof, request) => {
      const row = cohort.get(proof);
      if (!row || request.requestSha256 !== hash || request.action !== action) return null;
      const verified:VerifiedWatchInstallProof = {
        ...intent,installation:row.scope.installation,credentialId:row.credentialId,
        machineGeneration:proof === "renewed-machine-proof-A" ? 2 : 1,
        submitBeforeMs:Date.now()+(expired ? -1 : 1000),
        assertCurrent() { if (blocked.has(row.credentialId)) throw Error("synthetic lease revoked"); },
      };
      return verified;
    }),
    selectCurrent:vi.fn(async(proof, bound) => {
      const row = [...cohort.values()].find(x=>x.scope.installation===proof.installation)!;
      const selected = cross ? cohort.get("verified-machine-proof-B")! : row;
      const pinned = { ...selected,
        machineGeneration:selected.scope.installation===a.installation ? (changeGeneration?2:acceptedGenerationA) : 1,
        releaseReceiptSha256:signedRelease };
      const admission:ProtectedWatchMomentActorAdmission = {
        ...bound,scope:selected.scope,credentialId:selected.credentialId,deviceId:selected.deviceId,submitBeforeMs:proof.submitBeforeMs,
        haUserHash:"b".repeat(64),corePair:{pair_binding:fingerprint,pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"c".repeat(32)},
        selection:{consent_generation:fingerprint,registration_id:"synthetic-reg",apns_token_sha256:fingerprint,
          apns_environment:changeRealm?"production":selected.realm,protected_release_receipt_sha256:signedRelease},
        assertCurrent(){proof.assertCurrent();},
      };
      return {pinned,admission};
    }),
    actorConfig:vi.fn(()=>null),
  };
  const submit=(name:string)=>forwardSharedWatchEnrollment(authority,name,action,"null");
  expect(sharedDefault.fetch().status).toBe(404);
  expect((await submit("verified-machine-proof-A")).status).toBe(200);
  expect((await submit("verified-machine-proof-B")).status).toBe(200);
  expect(contacted).toEqual([expectedA,expectedB]);
  cross = true; expect((await submit("verified-machine-proof-A")).status).toBe(403); cross=false;
  changeGeneration = true; expect((await submit("verified-machine-proof-A")).status).toBe(403); changeGeneration=false;
  changeRealm = true; expect((await submit("verified-machine-proof-A")).status).toBe(403); changeRealm=false;
  expired = true; expect((await submit("verified-machine-proof-A")).status).toBe(403); expired=false;
  blocked.add("auth-install-a"); expect((await submit("verified-machine-proof-A")).status).toBe(403);
  expect((await submit("verified-machine-proof-B")).status).toBe(200);
  // Renew only at the independently authorized machine generation; an old
  // credential proof is never upgraded through the shared selector.
  blocked.delete("auth-install-a");
  acceptedGenerationA=2;
  expect((await submit("verified-machine-proof-A")).status).toBe(403);
  expect((await submit("renewed-machine-proof-A")).status).toBe(200);
  expect((await forwardSharedWatchEnrollment(authority,"renewed-machine-proof-A","publication_dispatch","null")).status).toBe(403);
  expect(contacted).toEqual([expectedA,expectedB,expectedB,expectedA]);
  expect(authority.actorConfig).not.toHaveBeenCalled();
  expect((await runSharedWatchEnrollment(null,{DB:env.DB},{} as DurableObjectState,"opaque",action,"null")).status).toBe(403);
});

it("real shared SQLite actor is dark without protected authority even when DB exists", async () => {
  const namespace=(env as unknown as {CLOSED_SHARED_WATCH_ACTOR_FIXTURE:DurableObjectNamespace<SharedWatchEnrollmentActor>}).CLOSED_SHARED_WATCH_ACTOR_FIXTURE;
  const handle=namespace.get(namespace.idFromName("synthetic-owner-only"));
  expect((await handle.fetch(new Request("https://nothing.invalid"))).status).toBe(404);
  expect((await handle.watchEnrollment("opaque-fixture-proof","native_challenge","null")).status).toBe(403);
});

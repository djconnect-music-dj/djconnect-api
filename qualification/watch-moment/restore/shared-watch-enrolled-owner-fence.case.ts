import {env, runInDurableObject} from "cloudflare:test";
import {expect, it} from "vitest";
import {canonical} from "../../../src/surface-push/wire";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {openSharedWatchAdmissionJournal, sharedWatchLeaseSigningBytes,
  type WatchEnrollmentLeaseIdentity} from "../../../src/watch-lifecycle/shared-watch-admission-journal";

it("captures an actor-local owner fence from the exact stored signed lease and closes it on revocation", async()=>{
  const namespace=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
  const digest="a".repeat(64), start=1_800_000_000_000;
  const key=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
  const scope={installation:"owner-fence-install",receiver:"owner-fence-receiver",incarnation:"pair-1",
    epoch:1,key_fingerprint:digest};
  const foreign={...scope,installation:"other-owner-install"};
  const name=await watchRestoreActorName(scope);
  const owner={scope,credentialId:"owner-fence-key",machineGeneration:1,deviceId:"djconnect-watchos-ABCDEF123456",
    realm:"production" as const,releaseReceiptSha256:"b".repeat(64),corePair:{pair_binding:digest,
      pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"c".repeat(32)}};
  const identity:WatchEnrollmentLeaseIdentity={...owner,selection:{consent_generation:"d".repeat(64),
    registration_id:"synthetic-reg",apns_token_sha256:"e".repeat(64)}};
  await runInDurableObject(namespace.get(namespace.idFromName(name!)),async(_instance,state)=>{
    expect(await openSharedWatchAdmissionJournal(state,namespace,foreign)).toBeNull();
    const journal=(await openSharedWatchAdmissionJournal(state,namespace,scope))!;
    let now=start;
    const clock=()=>now;
    const commit=async(action:string,revision:number,data:WatchEnrollmentLeaseIdentity)=>{
      const command={version:1,action,revision,identity:data,issuedAtMs:now,expiresAtMs:now+30_000};
      const signature=new Uint8Array(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,
        sharedWatchLeaseSigningBytes(command)));
      return journal.apply(canonical(command),signature,key.publicKey,()=>{},clock);
    };
    expect(journal.captureEnrolledOwner(owner,clock)).toBeNull(); // D1 metadata alone is never current.
    expect(await commit("install",1,identity)).toBe(true);
    for(const invalid of [{...owner,scope:foreign},{...owner,realm:"sandbox" as const},
      {...owner,releaseReceiptSha256:"f".repeat(64)},{...owner,deviceId:"djconnect-watchos-ZZZZZZZZZZZZ"},
      {...owner,credentialId:"other-key"},{...owner,machineGeneration:2},
      {...owner,corePair:{...owner.corePair,profile_binding:"f".repeat(32)}},identity]){
      expect(journal.captureEnrolledOwner(invalid,clock)).toBeNull();
    }
    const fence=journal.captureEnrolledOwner(owner,clock)!;
    expect(fence).toBeTypeOf("function");
    expect(fence).not.toThrow();
    await Promise.resolve();
    expect(fence).not.toThrow();
    now++;
    const next={...identity,machineGeneration:2};
    expect(await commit("renew",2,next)).toBe(true);
    expect(fence).toThrow();
    expect(journal.captureEnrolledOwner(owner,clock)).toBeNull();
    const renewedOwner={...owner,machineGeneration:2};
    const renewedFence=journal.captureEnrolledOwner(renewedOwner,clock)!;
    expect(renewedFence).not.toThrow();
    now++;
    expect(await commit("withdraw",3,next)).toBe(true);
    expect(renewedFence).toThrow();
    expect(journal.captureEnrolledOwner(renewedOwner,clock)).toBeNull();
    const reopened=(await openSharedWatchAdmissionJournal(state,namespace,scope))!;
    expect(reopened.captureEnrolledOwner(renewedOwner,clock)).toBeNull();
  });
});

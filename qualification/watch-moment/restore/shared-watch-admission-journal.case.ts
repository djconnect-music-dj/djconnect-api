import {env, runInDurableObject} from "cloudflare:test";
import {expect, it} from "vitest";
import {canonical} from "../../../src/surface-push/wire";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {openSharedWatchAdmissionJournal, sharedWatchLeaseSigningBytes,
  type WatchEnrollmentLeaseIdentity} from "../../../src/watch-lifecycle/shared-watch-admission-journal";

it("signs and durably isolates two independent Watch installs, renew and withdrawal", async()=>{
  const namespace=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
  const fingerprint="a".repeat(64), start=1_800_000_000_000;
  const keygen=()=>crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
  const [keyA,keyB]=await Promise.all([keygen(),keygen()]);
  const scope=(installation:string)=>({installation,receiver:"same-local-receiver",incarnation:"same-local-pair",
    epoch:1,key_fingerprint:fingerprint});
  const a=scope("install-control-a"),b=scope("install-control-b");
  const [nameA,nameB]=await Promise.all([watchRestoreActorName(a),watchRestoreActorName(b)]);
  expect(nameA).not.toBe(nameB);
  const identity=(s:typeof a,realm:WatchEnrollmentLeaseIdentity["realm"]):WatchEnrollmentLeaseIdentity=>({
    scope:s,credentialId:s.installation,machineGeneration:1,deviceId:"djconnect-watchos-ABCDEF123456",realm,
    releaseReceiptSha256:"b".repeat(64),corePair:{pair_binding:fingerprint,pair_generation:"01234567-89ab-4cde-8f01-234567890123",
      profile_binding:"c".repeat(32)},selection:{consent_generation:"d".repeat(64),registration_id:"synthetic-reg",apns_token_sha256:"e".repeat(64)},
  });
  const a1=identity(a,"sandbox"),a2={...a1,machineGeneration:2}, b1=identity(b,"production");
  const stubA=namespace.get(namespace.idFromName(nameA!)),stubB=namespace.get(namespace.idFromName(nameB!));
  const command=(id:WatchEnrollmentLeaseIdentity,action:string,revision:number,issuedAtMs:number)=>({
    version:1,identity:id,action,revision,issuedAtMs,expiresAtMs:issuedAtMs+30_000,
  });
  const sign=async(key:CryptoKey,c:unknown)=>new Uint8Array(await crypto.subtle.sign(
    {name:"ECDSA",hash:"SHA-256"},key,sharedWatchLeaseSigningBytes(c)));
  await runInDurableObject(stubA,async(_instance,state)=>{
    expect(await openSharedWatchAdmissionJournal(state,namespace,b)).toBeNull();
    const journal=(await openSharedWatchAdmissionJournal(state,namespace,a))!;
    let now=start;
    const c1=command(a1,"install",1,now);
    expect(journal.guard(a1,()=>now)).toBeNull();
    expect(await journal.apply(canonical(c1),await sign(keyB.privateKey,c1),keyA.publicKey,()=>{},()=>now)).toBe(false);
    expect(await journal.apply(canonical(c1),await sign(keyA.privateKey,c1),keyA.publicKey,()=>{},()=>now)).toBe(true);
    const old=journal.guard(a1,()=>now)!;
    expect(old).toBeTypeOf("function");
    const cross=command(b1,"renew",2,++now);
    expect(await journal.apply(canonical(cross),await sign(keyA.privateKey,cross),keyA.publicKey,()=>{},()=>now)).toBe(false);
    expect(() => old()).not.toThrow();
    const c2=command(a2,"renew",2,++now);
    expect(await journal.apply(canonical(c2),await sign(keyA.privateKey,c2),keyA.publicKey,()=>{},()=>now)).toBe(true);
    expect(old).toThrow();
    expect(journal.guard(a1,()=>now)).toBeNull();
    const renewed=journal.guard(a2,()=>now)!;
    expect(() => renewed()).not.toThrow();
    const off=command(a2,"withdraw",3,++now);
    expect(await journal.apply(canonical(off),await sign(keyA.privateKey,off),keyA.publicKey,()=>{},()=>now)).toBe(true);
    expect(renewed).toThrow();
    const crossReopen=command(a2,"renew",4,++now);
    expect(await journal.apply(canonical(crossReopen),await sign(keyA.privateKey,crossReopen),keyA.publicKey,()=>{},()=>now)).toBe(false);
    expect(journal.guard(a2,()=>now)).toBeNull();
  });
  await runInDurableObject(stubB,async(_instance,state)=>{
    const journal=(await openSharedWatchAdmissionJournal(state,namespace,b))!;
    let now=start;
    const install=command(b1,"install",1,now);
    expect(await journal.apply(canonical(install),await sign(keyB.privateKey,install),keyB.publicKey,()=>{},()=>now)).toBe(true);
    const live=journal.guard(b1,()=>now)!;
    expect(() => live()).not.toThrow();
    expect(journal.guard(a1,()=>now)).toBeNull();
    now+=30_000;
    expect(live).toThrow();
    expect(journal.guard(b1,()=>now)).toBeNull();
    now=start+1;
    expect(live).toThrow(); // A clock rollback cannot reopen a closed guard.
    const reopened=(await openSharedWatchAdmissionJournal(state,namespace,b))!;
    expect(reopened.guard(b1,()=>now)).toBeNull(); // Nor can it reacquire after reopening the journal.
  });
});

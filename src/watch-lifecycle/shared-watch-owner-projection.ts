/** Private control-plane projection into migration 0042. Not an HTTP or RPC entry point. */
import {watchDispatchScopeBinding,type WatchDispatchScope} from "./dispatch-identity";
import {watchMomentProtectedApplePolicy,watchMomentRole,type ProtectedWatchMomentRelease} from "./moment-release-policy";
import {need} from "../surface-push/wire";

type Coordinate = Readonly<WatchDispatchScope & {
 credential_id:string; machine_generation:number; pair_binding:string; pair_generation:string;
 profile_binding:string; ha_user_hash:string; device_id:string; realm:"sandbox"|"production";
 signed_build:string; release_receipt_sha256:string; expires_ms:number;
}>;

type Intent = Readonly<{
 action:"activate"|"off"|"retire";
 owner:Coordinate;
 preference:Readonly<{revision:number; operation:string; body_hash:string}> | null;
}>;

export interface WatchOwnerProjectionAuthority {
 /** Authenticates the committed pair and owner revision independently of D1 or caller input.
  * For a negative, supplies a separately authorized exact generation, not a generic owner delete. */
 admit(wire:unknown,signal:AbortSignal):Promise<Intent|null>;
 readRelease(digest:string,signal:AbortSignal):Promise<Readonly<{role:typeof watchMomentRole;
  release:ProtectedWatchMomentRelease;expiresAtMs:number;assertCurrent():void}>|null>;
 /** Execute once, under the same stable actor that admits provider entry.
  * For OFF/retirement, the actor must durably latch the negative before calling commit.
  * Neither callers nor D1 rereads may supply this fence. Throw if unprovisioned. */
 withOwnerTransition(intent:Intent,signal:AbortSignal,commit:(assertCurrent:()=>void)=>Promise<boolean>):Promise<boolean>;
}
const id=/^[A-Za-z0-9._~-]{1,160}$/;
const hex=/^[a-f0-9]{64}$/;
const uuid4=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const matches=(pattern:RegExp,value:unknown)=>typeof value==="string"&&pattern.test(value);
const fields=["credential_id","installation","machine_generation","receiver","incarnation","epoch","key_fingerprint",
 "pair_binding","pair_generation","profile_binding","ha_user_hash","device_id","realm","signed_build",
 "release_receipt_sha256","expires_ms"] as const;
const tuple=(owner:Coordinate)=>fields.map(name=>owner[name]);
const wall="CAST(unixepoch('subsec')*1000 AS INTEGER)";
function current(check:()=>void) {
 const result:unknown=check();
 if(result instanceof Promise)void result.catch(()=>{});
 need(result===undefined);
}

export function createSharedWatchOwnerProjection(db:D1Database,authority?:Readonly<WatchOwnerProjectionAuthority>) {
 if(!authority)return null;
 const admit=authority.admit.bind(authority),readRelease=authority.readRelease.bind(authority);
 const transition=authority.withOwnerTransition.bind(authority);
 return async (wire:unknown,signal:AbortSignal):Promise<boolean>=>{
  try {
   signal.throwIfAborted();
   const admitted=await admit(wire,signal);
   if(!admitted)return false;
   const owner=Object.freeze({...admitted.owner});
   const preference=admitted.preference?Object.freeze({...admitted.preference}):null;
   const action=admitted.action;
   need(Object.keys(owner).length===fields.length&&fields.every(name=>Object.hasOwn(owner,name))&&
    watchDispatchScopeBinding(owner)&&matches(id,owner.credential_id)&&Number.isSafeInteger(owner.machine_generation)&&
    owner.machine_generation>0&&matches(hex,owner.pair_binding)&&matches(uuid4,owner.pair_generation)&&matches(/^[a-f0-9]{32}$/,owner.profile_binding)&&
    matches(hex,owner.ha_user_hash)&&matches(/^djconnect-watchos-[A-Za-z0-9]{12}$/,owner.device_id)&&
    (owner.realm==="sandbox"||owner.realm==="production")&&matches(/^[1-9][0-9]{0,19}$/,owner.signed_build)&&
    matches(hex,owner.release_receipt_sha256)&&Number.isSafeInteger(owner.expires_ms)&&owner.expires_ms>0);
   need(action==="activate"||action==="off"||action==="retire");
   need(action==="activate"?preference&&Number.isSafeInteger(preference.revision)&&preference.revision>0&&
    matches(id,preference.operation)&&matches(hex,preference.body_hash):preference===null);
   const intent=Object.freeze({action,owner,preference});
   let release:Awaited<ReturnType<WatchOwnerProjectionAuthority["readRelease"]>>=null;
   if(action==="activate"){
    release=await readRelease(owner.release_receipt_sha256,signal);
    need(release&&release.role===watchMomentRole);
    watchMomentProtectedApplePolicy(release.release);
    need(release.release.protected_release_receipt_sha256===owner.release_receipt_sha256&&
     release.release.signed_build===owner.signed_build&&release.release.apns_environment===owner.realm&&
     Number.isSafeInteger(release.expiresAtMs)&&owner.expires_ms<=release.expiresAtMs&&owner.expires_ms>Date.now());
   }
   let entered=false,projected=false;
   const final=await transition(intent,signal,async assertCurrent=>{
    need(!entered);entered=true;
    signal.throwIfAborted();current(assertCurrent);
    const values=tuple(owner);
    if(action!=="activate"){
     // Do not demand current enrollment or ON to retire. Compare the entire immutable generation
     // so a delayed OFF after replacement cannot retire the new owner.
     const result=await db.prepare(`UPDATE shared_watch_moment_owners_v1 SET retired=1
      WHERE ${fields.map(f=>f+"=?").join(" AND ")} AND retired=0`).bind(...values).run();
     return projected=result.meta.changes===1;
    }
    need(release&&preference&&owner.expires_ms>Date.now());
    current(release.assertCurrent);current(assertCurrent);
    const result=await db.prepare(`INSERT INTO shared_watch_moment_owners_v1 (${fields.join(",")})
     SELECT ${fields.map(()=>"?").join(",")}
     WHERE ?>${wall}
       AND EXISTS(SELECT 1 FROM install_tokens c JOIN watch_lifecycle_preference p ON p.installation=c.ha_install_id
        JOIN watch_lifecycle_issuer i ON i.installation=p.installation AND i.epoch=p.epoch
        WHERE c.id=? AND c.ha_install_id=? AND c.disabled=0 AND (c.ha_user_hash IS NULL OR c.ha_user_hash=?)
        AND p.receiver=? AND p.incarnation=? AND p.epoch=? AND p.enabled=1 AND p.sealed=0 AND p.retired=0
        AND p.revision=? AND p.operation=? AND p.body_hash=? AND i.scope='watch-lifecycle'
        AND i.active=1 AND i.key_fingerprint=? AND i.public_spki_hex IS NOT NULL)
       AND NOT EXISTS(SELECT 1 FROM shared_watch_moment_owners_v1
        WHERE credential_id=? AND (machine_generation>=? OR retired=0))`)
     .bind(...values,owner.expires_ms,owner.credential_id,owner.installation,owner.ha_user_hash,
      owner.receiver,owner.incarnation,owner.epoch,preference.revision,preference.operation,preference.body_hash,
      owner.key_fingerprint,owner.credential_id,owner.machine_generation).run();
    return projected=result.meta.changes===1;
   });
   return entered&&projected&&final===true;
  } catch {return false;}
 };
}

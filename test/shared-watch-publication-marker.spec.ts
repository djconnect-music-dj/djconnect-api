import {env} from "cloudflare:test";
import {expect,it} from "vitest";
import base from "../migrations/0001_initial.sql?raw";
import schema from "../migrations/0039_protected_watch_registration_writes.sql?raw";
import {sha256Hex} from "../src/crypto";
import {watchDispatchScopeBinding} from "../src/watch-lifecycle/dispatch-identity";
import {readCurrentWatchPublicationNonce} from "../src/watch-lifecycle/protected-shared-watch-publication";
import type {ProtectedWatchMomentActorAdmission} from "../src/watch-lifecycle/protected-moment-dispatcher";

it("requires the actual migration's exact current row/nonce and rejects pending provider invalidation",async()=>{
  for (const sql of [base,schema]) {
    const clean=sql.replace(/^\s*--[^\n]*$/gm,"");
    if (sql===schema) for (const field of ["moment_owner_hash TEXT","moment_opt_in_id TEXT","moment_opt_in_at_ms INTEGER"])
      await env.DB.prepare("ALTER TABLE registrations ADD COLUMN "+field).run();
    for (const statement of clean.trim().split(/(?<=;)\s*(?=CREATE (?:TABLE|INDEX|TRIGGER))/))
      if(statement.trim()) await env.DB.prepare(statement).run();
  }
  const scope={installation:"fixture-install",receiver:"fixture-receiver",incarnation:"fixture-incarnation",epoch:1,key_fingerprint:"a".repeat(64)};
  const owner="b".repeat(64), token="c".repeat(64), deviceId="djconnect-watchos-AB1234CD5678";
  const admitted={scope,deviceId,haUserHash:owner,selection:{registration_id:"fixture",apns_token_sha256:token,
    apns_environment:"sandbox"}} as ProtectedWatchMomentActorAdmission;
  await env.DB.prepare(`INSERT INTO registrations (id,ha_install_id,ha_user_hash,device_id,client_type,apns_token_hash,apns_token_nonce,
    apns_environment,topic,app_bundle_id) VALUES ('fixture',?,?,?,'watchos',?,'exact-nonce','sandbox','dev.djconnect.ios.watch','dev.djconnect.ios.watch')`)
    .bind(scope.installation,owner,deviceId,token).run();
  const read=(a=admitted)=>readCurrentWatchPublicationNonce(env.DB,a);
  expect(await read()).toBeNull();
  await env.DB.prepare("INSERT INTO protected_watch_registrations (installation,device,scope,registration,nonce,token_hash) VALUES (?,?,?,'fixture','old-nonce',?)")
    .bind(scope.installation,deviceId,watchDispatchScopeBinding(scope),token).run();
  expect(await read()).toBeNull();
  await env.DB.prepare("UPDATE protected_watch_registrations SET nonce='exact-nonce'").run();
  expect(await read()).toBe(await sha256Hex("exact-nonce"));
  expect(await read({...admitted,scope:{...scope,installation:"other-install"}})).toBeNull();
  expect(await read({...admitted,selection:{...admitted.selection,apns_environment:"production"}})).toBeNull();
  await env.DB.prepare("UPDATE registrations SET disabled=1, invalid=1,last_error_code='InvalidWatchToken' WHERE id='fixture'").run();
  expect(await env.DB.prepare("SELECT disabled,invalid FROM registrations WHERE id='fixture'").first()).toEqual({disabled:0,invalid:0});
  expect(await env.DB.prepare("SELECT pending_invalidation FROM protected_watch_registrations WHERE registration='fixture'").first()).toEqual({pending_invalidation:1});
  expect(await read()).toBeNull();
});

import { sha256Hex } from "../crypto";
import { WatchRestoreAuthority, type WatchPreferenceState } from "./restore-authority";
import { readWatchPreferenceAcceptance } from "./preference-acceptance";
import { verifyLifecycleProof } from "./proof";
import { canonical, parseStrictJson } from "../surface-push/wire";
import { watchDispatchScopeBinding, watchRestoreActorName, type WatchDispatchScope } from "./dispatch-identity";

const digest = /^[a-f0-9]{64}$/;
const uuid4 = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const identifier = /^[A-Za-z0-9._~-]{1,160}$/;
const maxLeaseMs = 30_000;

export interface WatchEnrollmentLeaseIdentity {
  scope: WatchDispatchScope;
  credentialId: string;
  machineGeneration: number;
  deviceId: string;
  realm: "sandbox" | "production";
  releaseReceiptSha256: string;
  corePair: {pair_binding:string; pair_generation:string; profile_binding:string};
  selection: {consent_generation:string; registration_id:string; apns_token_sha256:string};
}
export type WatchEnrollmentOwnerIdentity = Omit<WatchEnrollmentLeaseIdentity, "selection">;
interface LeaseCommand {
  version: 1;
  action: "install" | "renew" | "withdraw";
  revision: number;
  issuedAtMs: number;
  expiresAtMs: number;
  identity: WatchEnrollmentLeaseIdentity;
}

type LeaseRow = {
  identity: string;
  revision: number;
  issued_ms: number;
  expires_ms: number;
  retired: number;
  high_water_ms: number;
};
type CurrentControl = (identity: Readonly<WatchEnrollmentLeaseIdentity>, action: LeaseCommand["action"]) => void;

function keys<T>(value: T, expected: readonly string[]) {
  return !!value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === expected.length && expected.every(key=>Object.hasOwn(value,key));
}
const positive = (value: number) => Number.isSafeInteger(value) && value > 0;
const identityKeys = ["scope","credentialId","machineGeneration","deviceId","realm","releaseReceiptSha256","corePair","selection"];
function validIdentity(id: WatchEnrollmentLeaseIdentity) {
  return keys(id,identityKeys) &&
    keys(id.scope,["installation","receiver","incarnation","epoch","key_fingerprint"]) && !!watchDispatchScopeBinding(id.scope) &&
    typeof id.credentialId==="string" && identifier.test(id.credentialId) && positive(id.machineGeneration) &&
    typeof id.deviceId==="string" && /^djconnect-watchos-[A-Za-z0-9]{12}$/.test(id.deviceId) &&
    (id.realm==="sandbox" || id.realm==="production") && typeof id.releaseReceiptSha256==="string" && digest.test(id.releaseReceiptSha256) &&
    keys(id.corePair,["pair_binding","pair_generation","profile_binding"]) &&
    typeof id.corePair.pair_binding==="string" && digest.test(id.corePair.pair_binding) &&
    typeof id.corePair.pair_generation==="string" && uuid4.test(id.corePair.pair_generation) &&
    typeof id.corePair.profile_binding==="string" && /^[a-f0-9]{32}$/.test(id.corePair.profile_binding) &&
    keys(id.selection,["consent_generation","registration_id","apns_token_sha256"]) &&
    typeof id.selection.consent_generation==="string" && digest.test(id.selection.consent_generation) &&
    typeof id.selection.registration_id==="string" && identifier.test(id.selection.registration_id) &&
    typeof id.selection.apns_token_sha256==="string" && digest.test(id.selection.apns_token_sha256);
}

export const sharedWatchLeaseSigningBytes = (command: unknown) =>
  Uint8Array.from(new TextEncoder().encode(canonical(["DJC-SHARED-WATCH-ENROLLMENT-LEASE-V1", command])));

function requireSynchronousCurrent(callback: CurrentControl, id: Readonly<WatchEnrollmentLeaseIdentity>, action: LeaseCommand["action"]) {
  const result: unknown = callback(id, action);
  if (result === undefined) return;
  if (result instanceof Promise) void result.catch(()=>{});
  throw Error("watch_control_must_be_synchronous");
}

function sameOtherCoordinates(a: string, b: WatchEnrollmentLeaseIdentity) {
  const old = parseStrictJson(a) as WatchEnrollmentLeaseIdentity;
  const {machineGeneration: oldGeneration, ...oldRest} = old;
  const {machineGeneration: newGeneration, ...newRest} = b;
  return newGeneration >= oldGeneration && canonical(oldRest) === canonical(newRest);
}

/** Actor-local, synchronous fence. This table is not a Watch recipient, does
 * not mint installation authority, and its control endpoint is not exposed.
 * External issuer/token/pair writes must fence this stable actor BEFORE they
 * become observable. Independent later D1 reads cannot defeat an ABA race. */
export async function openSharedWatchAdmissionJournal(state: DurableObjectState,
  namespace: Pick<DurableObjectNamespace,"idFromName">, scope: WatchDispatchScope) {
  const name = await watchRestoreActorName(scope);
  if (!name || !state.id.equals(namespace.idFromName(name))) return null;
  const scopeBinding = watchDispatchScopeBinding(scope);
  const sql = state.storage.sql;
  const restore = new WatchRestoreAuthority(state.storage);
  const pendingPreference = () => sql.exec(
    "SELECT 1 FROM watch_restore_authority WHERE id=1 AND scope=? AND pending IS NOT NULL",scopeBinding,
  ).toArray().length!==0;
  sql.exec(`CREATE TABLE IF NOT EXISTS shared_watch_enrollment_lease_v1 (
    id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, revision INTEGER NOT NULL,
    issued_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, retired INTEGER NOT NULL CHECK(retired IN (0,1)),
    high_water_ms INTEGER NOT NULL
  )`);
  sql.exec(`CREATE TABLE IF NOT EXISTS shared_watch_enrollment_retirement_v1 (
    scope TEXT PRIMARY KEY NOT NULL, operation TEXT NOT NULL, body_sha256 TEXT NOT NULL
  )`);
  sql.exec(`CREATE TABLE IF NOT EXISTS shared_watch_enrollment_preference_off_v1 (
    scope TEXT PRIMARY KEY NOT NULL, revision INTEGER NOT NULL, operation TEXT NOT NULL, body_sha256 TEXT NOT NULL
  )`);
  const off = () => sql.exec<{revision:number;operation:string;body_sha256:string}>(
    "SELECT revision,operation,body_sha256 FROM shared_watch_enrollment_preference_off_v1 WHERE scope=?",scopeBinding,
  ).toArray()[0];
  const marks = () => sql.exec<{operation:string; body_sha256:string}>(
    "SELECT operation,body_sha256 FROM shared_watch_enrollment_retirement_v1 WHERE scope=?",scopeBinding,
  ).toArray()[0];
  const read = () => sql.exec<LeaseRow>(
    "SELECT identity,revision,issued_ms,expires_ms,retired,high_water_ms FROM shared_watch_enrollment_lease_v1 WHERE id=1",
  ).toArray()[0];

  const advanceClock = (observed: LeaseRow, at: number, readOnly = false) => {
    if (!positive(at) || at < observed.high_water_ms) return false;
    if (!readOnly && at > observed.high_water_ms) sql.exec(
      "UPDATE shared_watch_enrollment_lease_v1 SET high_water_ms=? WHERE id=1",at,
    );
    return true;
  };

  const journal = Object.freeze({
    /** Fence the already reserved signed OFF before its independent D1 CAS. */
    async blockPreferenceOff(body: Uint8Array, signature: Uint8Array, key: Uint8Array, audience: string,
      next: WatchPreferenceState, current: () => void, nowSeconds = () => Math.floor(Date.now()/1000)): Promise<boolean> {
      try {
        const original=Uint8Array.from(body);
        current();
        const claims=await verifyLifecycleProof(original,signature,key,audience,nowSeconds());
        if (!claims || claims.action!=="preference-write" || claims.enabled!==false ||
          claims.expected_version===undefined || watchDispatchScopeBinding(claims)!==scopeBinding) return false;
        const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",original)),
          byte=>byte.toString(16).padStart(2,"0")).join("");
        const exactPending=()=>{
          current();
          return nowSeconds()<claims.expiry && next.enabled===0 && next.revision===claims.expected_version!+1 &&
            next.operation===claims.operation && next.body_hash===hash && restore.classifyObservation(claims,next)==="pending";
        };
        if (!state.storage.transactionSync(()=>{
          const previous=off();
          if (!exactPending() || previous && previous.revision>=next.revision) return false;
          sql.exec("INSERT OR REPLACE INTO shared_watch_enrollment_preference_off_v1 VALUES (?,?,?,?)",
            scopeBinding,next.revision,claims.operation,hash);
          return true;
        })) return false;
        await state.storage.sync();
        const saved=off();
        return exactPending() && saved?.revision===next.revision && saved.operation===claims.operation && saved.body_sha256===hash;
      } catch { return false; }
    },
    hasPreferenceOff(next: WatchPreferenceState): boolean {
      const saved=off();
      return next.enabled===0 && saved?.revision===next.revision && saved.operation===next.operation && saved.body_sha256===next.body_hash;
    },
    /** Existing signed lifecycle retire, additionally latched here before the
     * independent Watch D1 mutation. A missing positive lease cannot bypass it. */
    async blockLifecycleRetirement(body: Uint8Array, signature: Uint8Array, enrolledKey: Uint8Array,
      audience: string, current: () => void, nowSeconds = () => Math.floor(Date.now()/1000)): Promise<boolean> {
      try {
        current();
        const original=Uint8Array.from(body);
        const claims=await verifyLifecycleProof(original,signature,enrolledKey,audience,nowSeconds());
        if (!claims || claims.action!=="retire" || watchDispatchScopeBinding(claims)!==scopeBinding) return false;
        current();
        const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",original)),
          byte=>byte.toString(16).padStart(2,"0")).join("");
        current();
        if (nowSeconds()>=claims.expiry) return false;
        sql.exec("INSERT OR IGNORE INTO shared_watch_enrollment_retirement_v1 VALUES (?,?,?)",scopeBinding,claims.operation,hash);
        await state.storage.sync();
        current();
        const mark=marks();
        return mark?.operation===claims.operation && mark.body_sha256===hash && nowSeconds()<claims.expiry;
      } catch { return false; }
    },
    hasLifecycleRetirement(operation: string, hash: string): boolean {
      const row=marks();
      return row?.operation===operation && row.body_sha256===hash;
    },
    /** Only the protected owner adapter can call this with its pinned P-256
     * control issuer and causal currentness check. Never expose as an RPC. */
    async apply(wire: string, signature: Uint8Array<ArrayBuffer>, pinnedIssuer: CryptoKey, current: CurrentControl,
      now = Date.now, acceptedOn?: WatchPreferenceState): Promise<boolean> {
      try {
        if (typeof wire !== "string" || wire.length > 4096 || signature.length !== 64 ||
            pinnedIssuer.type !== "public" || pinnedIssuer.algorithm.name !== "ECDSA" ||
            (pinnedIssuer.algorithm as {namedCurve?: string}).namedCurve !== "P-256") return false;
        const command = parseStrictJson(wire) as LeaseCommand;
        if (!keys(command,["version","action","revision","issuedAtMs","expiresAtMs","identity"]) ||
            command.version!==1 || !["install","renew","withdraw"].includes(command.action) ||
            !positive(command.revision) || !positive(command.issuedAtMs) || !positive(command.expiresAtMs) ||
            command.expiresAtMs <= command.issuedAtMs || command.expiresAtMs-command.issuedAtMs > maxLeaseMs ||
            !validIdentity(command.identity) || watchDispatchScopeBinding(command.identity.scope)!==scopeBinding ||
            canonical(command)!==wire) return false;
        const frozen = Object.freeze({ ...command.identity,scope:Object.freeze(command.identity.scope),
          corePair:Object.freeze(command.identity.corePair),selection:Object.freeze(command.identity.selection) });
        requireSynchronousCurrent(current,frozen,command.action);
        if (!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},pinnedIssuer,signature,sharedWatchLeaseSigningBytes(command))) return false;
        requireSynchronousCurrent(current,frozen,command.action);
        const at = now();
        if (!positive(at) || command.issuedAtMs > at || at >= command.expiresAtMs) return false;
        const encoded = canonical(frozen);
        const accepted = acceptedOn && Object.freeze({...acceptedOn});
        const generation = accepted && await sha256Hex(canonical([accepted.revision,accepted.operation,accepted.body_hash]));
        const changed = state.storage.transactionSync(() => {
          requireSynchronousCurrent(current,frozen,command.action);
          if (marks() || pendingPreference()) return false;
          const row = read();
          const blocked=off();
          if (blocked && (!accepted || accepted.revision<=blocked.revision ||
            generation!==frozen.selection.consent_generation ||
            !readWatchPreferenceAcceptance(state.storage,frozen.scope,accepted) ||
            command.action==="withdraw")) return false;
          const clearOff=()=>{if(blocked)sql.exec("DELETE FROM shared_watch_enrollment_preference_off_v1 WHERE scope=?",scopeBinding);};
          if (!row) {
            if (command.action!=="install" || command.revision!==1) return false;
            sql.exec("INSERT INTO shared_watch_enrollment_lease_v1 VALUES (1,?,?,?,?,0,?)",
              encoded,command.revision,command.issuedAtMs,command.expiresAtMs,at);
            clearOff();
            return true;
          }
          const previous = parseStrictJson(row.identity) as WatchEnrollmentLeaseIdentity;
          const comparison = blocked ? {...frozen,selection:{...frozen.selection,consent_generation:previous.selection.consent_generation}} : frozen;
          if (!advanceClock(row,at) || row.retired || command.action==="install" || command.revision!==row.revision+1 ||
              command.issuedAtMs <= row.issued_ms || !sameOtherCoordinates(row.identity,comparison) ||
              (command.action==="renew" && command.expiresAtMs <= row.expires_ms) ||
              (command.action==="withdraw" && encoded!==row.identity)) return false;
          sql.exec("UPDATE shared_watch_enrollment_lease_v1 SET identity=?,revision=?,issued_ms=?,expires_ms=?,retired=? WHERE id=1",
            encoded,command.revision,command.issuedAtMs,command.expiresAtMs,command.action==="withdraw"?1:0);
          clearOff();
          return true;
        });
        if (!changed) return false;
        await state.storage.sync();
        requireSynchronousCurrent(current,frozen,command.action);
        const saved = read();
        // An overlapping local revocation/rotation must never ACK an old lease.
        return !marks() && !off() && !pendingPreference() && !!saved && saved.identity === encoded && saved.revision === command.revision &&
          saved.retired === (command.action==="withdraw"?1:0) && now() < saved.expires_ms;
      } catch {
        return false;
      }
    },
    /** Positive enrolled-owner precheck. Selects no recipient or registration
     * from the request: the full coordinates are read from this stable actor’s
     * signed lease and re-checked by the exact guard. The returned closure is
     * actor-local and must never cross RPC. OFF snapshot reads are separate. */
    captureEnrolledOwner(owner: Readonly<WatchEnrollmentOwnerIdentity>, now = Date.now): (()=>void) | null {
      try {
        if (!keys(owner, identityKeys.filter(k=>k!=="selection")) ||
            watchDispatchScopeBinding(owner.scope)!==scopeBinding) return null;
        const row = read();
        if (!row) return null;
        const stored = parseStrictJson(row.identity) as WatchEnrollmentLeaseIdentity;
        if (!validIdentity(stored)) return null;
        const {selection: _, ...storedOwner} = stored;
        if (canonical(owner)!==canonical(storedOwner)) return null;
        return journal.guard(stored,now);
      } catch {
        return null;
      }
    },
    /** Capture only the stored exact current revision. On every subsequent
     * operation invoke this local guard before/after awaits; renew/off closes it. */
    guard(id: WatchEnrollmentLeaseIdentity, now = Date.now, readOnly = false): (()=>void) | null {
      if (!validIdentity(id) || marks() || off() || pendingPreference() || watchDispatchScopeBinding(id.scope)!==scopeBinding) return null;
      const encoded=canonical(id), captured=read();
      const at = now();
      if (!captured || !advanceClock(captured,at,readOnly) || captured.retired || captured.identity!==encoded ||
          at<captured.issued_ms || at>=captured.expires_ms) return null;
      let closed = false, highWater = at;
      return () => {
        if (closed) throw Error("watch_installation_lease_not_current");
        const observed=read(), at=now();
        if (at<highWater || marks() || off() || pendingPreference() || !observed || !advanceClock(observed,at,readOnly) || observed.retired || observed.identity!==encoded ||
            observed.revision!==captured.revision || at<observed.issued_ms || at>=observed.expires_ms) {
          closed = true;
          throw Error("watch_installation_lease_not_current");
        }
        highWater = at;
      };
    },
  });
  return journal;
}

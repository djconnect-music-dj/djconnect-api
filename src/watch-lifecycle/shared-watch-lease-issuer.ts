import { authenticateInstallation } from "../native-push/installation-publisher";
import { canonical } from "../surface-push/wire";
import { sha256Hex } from "../crypto";
import { boundedWork } from "../watch-moment/service";
import { watchDispatchScopeBinding, type WatchDispatchScope } from "./dispatch-identity";
import { readCurrentWatchMomentFacts } from "./moment-current-facts";
import { readWatchPreferenceAcceptance } from "./preference-acceptance";
import { watchMomentProtectedApplePolicy, type ProtectedWatchMomentRelease } from "./moment-recipient-admission";
import { openSharedWatchAdmissionJournal, sharedWatchLeaseSigningBytes, type WatchEnrollmentLeaseIdentity } from "./shared-watch-admission-journal";

const leaseAudience = "djconnect-watch-installation-lease-control-v1";
const digest = /^[a-f0-9]{64}$/;
type Action = "install" | "renew";
interface MachineLeaseIntent {
  readonly audience: typeof leaseAudience;
  readonly action: Action;
  readonly revision: number;
}
interface WatchLeaseMachine {
  readonly intent: MachineLeaseIntent;
  readonly scope: WatchDispatchScope;
  readonly credentialId: string;
  readonly machineGeneration: number;
  readonly expiresAtMs: number;
  readonly ownerHash: string;
  readonly deviceId: string;
  readonly corePair: WatchEnrollmentLeaseIdentity["corePair"];
  readonly release: ProtectedWatchMomentRelease;
  /** Synchronous, causal same-actor authority, including deployment removal. */
  assertCurrent(): void;
}
interface WatchLeaseIssuerPorts {
  readonly db: D1Database;
  readonly actor: DurableObjectState;
  readonly namespace: Pick<DurableObjectNamespace,"idFromName">;
  readonly signer: {
    readonly publicKey: CryptoKey;
    readonly fingerprint: string;
    sign(bytes: Uint8Array<ArrayBuffer>, signal: AbortSignal): Promise<Uint8Array<ArrayBuffer>>;
    assertCurrent(): void;
  };
  authorizeMachine(credential: Readonly<{id:string; installation:string}>, opaque: string,
    intent: Readonly<MachineLeaseIntent>, signal: AbortSignal): Promise<WatchLeaseMachine|null>;
  assertSignedWatchCatalogCurrent(release: Readonly<ProtectedWatchMomentRelease>): void;
  // Expected real protected signing and enrollment issuers. All roles disjoint.
  readonly excludedIssuerFingerprints: readonly string[];
}

function synchronous(result: unknown) {
  if (result === undefined) return true;
  if (result instanceof Promise) void result.catch(()=>{});
  return false;
}

/** No public route, picker or configuration fallback. Only a protected shared
 * Worker links the real native Watch catalog/role proof/ordered revocation. */
export function createSharedWatchLeaseIssuer(ports?: WatchLeaseIssuerPorts) {
  return async (request: Request, opaque: string, action: Action, revision: number): Promise<boolean> => {
    if (!ports || (action!=="install" && action!=="renew") || !Number.isSafeInteger(revision) || revision<1 ||
        typeof opaque!=="string" || !/^[A-Za-z0-9._~-]{1,8192}$/.test(opaque) || request.method!=="POST" ||
        request.headers.has("origin") || request.headers.has("cookie")) return false;
    try {
      const signal=AbortSignal.any([request.signal,AbortSignal.timeout(8_000)]);
      const auth=await boundedWork(authenticateInstallation(request,ports.db,()=>!signal.aborted),signal);
      const intent=Object.freeze({audience:leaseAudience,action,revision});
      const verified=await boundedWork(ports.authorizeMachine(
        Object.freeze({id:auth.id,installation:auth.ha_install_id}),opaque,intent,signal),signal);
      if (!verified || !watchDispatchScopeBinding(verified.scope) ||
          verified.scope.installation!==auth.ha_install_id || verified.credentialId!==auth.id ||
          canonical(verified.intent)!==canonical(intent) ||
          !Number.isSafeInteger(verified.machineGeneration) || verified.machineGeneration<1 ||
          !Number.isSafeInteger(verified.expiresAtMs) || verified.expiresAtMs<=Date.now() ||
          !digest.test(verified.ownerHash) || !/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(verified.deviceId)) return false;
      const machine=Object.freeze({...verified,scope:Object.freeze({...verified.scope}),
        corePair:Object.freeze({...verified.corePair}),release:Object.freeze({...verified.release})});
      const {signer}=ports;
      const publicKey=await crypto.subtle.exportKey("spki",signer.publicKey);
      if (!(publicKey instanceof ArrayBuffer)) return false;
      const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",publicKey)),
        byte=>byte.toString(16).padStart(2,"0")).join("");
      if (fingerprint!==signer.fingerprint || fingerprint===machine.scope.key_fingerprint ||
          ports.excludedIssuerFingerprints.length<2 || !ports.excludedIssuerFingerprints.every(f=>digest.test(f)) ||
          new Set(ports.excludedIssuerFingerprints).size!==ports.excludedIssuerFingerprints.length ||
          ports.excludedIssuerFingerprints.includes(fingerprint)) return false;
      watchMomentProtectedApplePolicy(machine.release);
      const current=()=>{
        signal.throwIfAborted();
        if (Date.now()>=machine.expiresAtMs || !synchronous(machine.assertCurrent()) ||
            !synchronous(signer.assertCurrent()) || !synchronous(ports.assertSignedWatchCatalogCurrent(machine.release))) {
          throw Error("watch_shared_lease_issuer_not_current");
        }
      };
      current();
      const journal=await openSharedWatchAdmissionJournal(ports.actor,ports.namespace,machine.scope);
      current();
      if (!journal) return false;
      const observe=async()=>{
        current();
        const row=await boundedWork(readCurrentWatchMomentFacts(ports.db,machine.scope,machine.credentialId,
          machine.ownerHash,machine.deviceId,machine.release.apns_environment),signal);
        current();
        const accepted=row&&readWatchPreferenceAcceptance(ports.actor.storage,machine.scope,row);
        if (!row || !accepted || accepted.accepted_at_ms>Date.now()) return null;
        return {consent_generation:await sha256Hex(canonical([row.revision,row.operation,row.body_hash])),
          registration_id:row.id,apns_token_sha256:row.token_hash,acceptedAt:accepted.accepted_at_ms, preference:{revision:row.revision,operation:row.operation,body_hash:row.body_hash,enabled:row.enabled,sealed:row.sealed}};
      };
      const first=await observe();
      if (!first) return false;
      const {acceptedAt:_,preference,...selection}=first;
      const identity:WatchEnrollmentLeaseIdentity={scope:machine.scope,credentialId:machine.credentialId,
        machineGeneration:machine.machineGeneration,deviceId:machine.deviceId,realm:machine.release.apns_environment,
        releaseReceiptSha256:machine.release.protected_release_receipt_sha256,corePair:machine.corePair,selection};
      const issuedAtMs=Date.now();
      const command={version:1,action,revision,issuedAtMs,expiresAtMs:Math.min(machine.expiresAtMs,issuedAtMs+30_000),identity};
      current();
      const signature=await boundedWork(signer.sign(sharedWatchLeaseSigningBytes(command),signal),signal);
      current();
      const after=await observe();
      if (!after || canonical(after)!==canonical(first)) return false;
      return await journal.apply(canonical(command),signature,signer.publicKey,current,Date.now,preference);
    } catch { return false; }
  };
}

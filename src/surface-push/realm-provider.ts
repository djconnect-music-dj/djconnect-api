import type { ApnsEnvironment } from "../types";
import { createSurfaceProvider, type ProviderConfiguration, type SurfaceProvider } from "./provider";
import { need } from "./wire";

// Each independently selected APNs credential has its own token, even in the
// same realm. Do not put private material in a serialized cache key or log it.
const MAX_SIGNERS_PER_REALM = 16;
const IDLE_EXPIRY_MS = 50 * 60 * 1000;
type Signer = {
 configuration: ProviderConfiguration;
 provider: SurfaceProvider;
 inUse: number;
 idleSince: number;
};
// Sets preserve LRU ordering without holding an extra reference to credentials.
const realmSigners = new Map<ApnsEnvironment, Set<Signer>>();
function matches(a: ProviderConfiguration, b: ProviderConfiguration): boolean {
 return a.APNS_TEAM_ID === b.APNS_TEAM_ID && a.APNS_KEY_ID === b.APNS_KEY_ID &&
  a.APNS_PRIVATE_KEY === b.APNS_PRIVATE_KEY;
}
function retire(pool: Set<Signer>, signer: Signer): void {
 pool.delete(signer);
 signer.provider.close();
}
function acquire(environment: ApnsEnvironment, requested: ProviderConfiguration): Signer {
 let pool = realmSigners.get(environment);
 if (!pool) {
  pool = new Set();
  realmSigners.set(environment, pool);
 }
 const now = Date.now();
 let existing: Signer | undefined;
 for (const signer of pool) {
  if (signer.inUse === 0 && now - signer.idleSince >= IDLE_EXPIRY_MS) retire(pool, signer);
  else if (matches(signer.configuration, requested)) existing = signer;
 }
 if (existing) {
  pool.delete(existing);
  pool.add(existing);
  existing.inUse++;
  return existing;
 }
 // Validate server configuration before evicting any usable cached signer.
 const provider = createSurfaceProvider(requested);
 if (pool.size === MAX_SIGNERS_PER_REALM) {
  const idle = [...pool].find(signer => signer.inUse === 0);
  if (!idle) {
   provider.close();
   need(false, "surface_provider_not_admitted", 503);
  }
  retire(pool, idle);
 }
 const signer = { configuration: requested, provider, inUse: 1, idleSince: now };
 pool.add(signer);
 return signer;
}

export function openRealmProvider(environment: ApnsEnvironment, configuration: ProviderConfiguration,
 clock: () => number = Date.now): SurfaceProvider {
 const requested = Object.freeze({
  APNS_TEAM_ID: configuration.APNS_TEAM_ID,
  APNS_KEY_ID: configuration.APNS_KEY_ID,
  APNS_PRIVATE_KEY: configuration.APNS_PRIVATE_KEY,
 });
 let closed = false, highWater = 0;
 const check = () => {
  const now = clock();
  need(!closed && Number.isSafeInteger(now) && now >= highWater && now >= 0, "surface_provider_not_admitted", 503);
  highWater = now;
 };
 return {
  async authorizeProvider() {
   check();
   const signer = acquire(environment, requested);
   try {
    const result = await signer.provider.authorizeProvider();
    check();
    return result;
   } finally {
    if (--signer.inUse === 0) signer.idleSince = Date.now();
   }
  },
  close() { closed = true; },
 };
}

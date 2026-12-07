import type { ApnsEnvironment } from "../types";
import { createSurfaceProvider, type ProviderConfiguration, type SurfaceProvider } from "./provider";
import { need } from "./wire";

// The Worker uses one APNs endpoint per realm. Keep the signer separate from
// request guards so a closed request cannot invalidate another request's token.
const realmSigners = new Map<ApnsEnvironment, {
 configuration: ProviderConfiguration;
 provider: SurfaceProvider;
}>();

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
   let entry = realmSigners.get(environment);
   if (!entry || entry.configuration.APNS_TEAM_ID !== requested.APNS_TEAM_ID ||
       entry.configuration.APNS_KEY_ID !== requested.APNS_KEY_ID ||
       entry.configuration.APNS_PRIVATE_KEY !== requested.APNS_PRIVATE_KEY) {
    const next = {configuration: requested, provider: createSurfaceProvider(requested)};
    entry?.provider.close();
    realmSigners.set(environment, next);
    entry = next;
   }
   const result = await entry.provider.authorizeProvider();
   check();
   need(realmSigners.get(environment) === entry, "surface_provider_not_admitted", 503);
   return result;
  },
  close() { closed = true; },
 };
}

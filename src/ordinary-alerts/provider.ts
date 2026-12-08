import {apnsProviderCredentials, type Fetcher} from "../apns";
import type {ApnsEnvironment, AppEnv} from "../types";
import {existingRelaySender, type Sender} from "../watch-moment/relay";

/** Resolve the provider before consuming an outbound recipient. The shared
 * sender uses the same realm-specific signer for the final provider effect. */
export function ordinaryMobileAlertSender(env: AppEnv, realm: ApnsEnvironment,
 now: () => number, fetcher: Fetcher): Sender | undefined {
 const provider = apnsProviderCredentials(env, realm);
 if (!provider) return undefined;
 return existingRelaySender(env, now, fetcher);
}

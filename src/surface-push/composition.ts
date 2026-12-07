/** Server composition only; public admission is a separate compiled gate. */
import { apnsProviderCredentials } from "../apns";
import type { ApnsEnvironment, AppEnv } from "../types";
import { createSurfaceIssuer } from "./issuer";
import { createSurfaceEnrollment } from "./enrollment";
import { ENROLLMENT_PREFIX } from "./enrollment-wire";
import { createSurfacePushHandler } from "./handler";
import { openRealmProvider } from "./realm-provider";
import { type SurfaceProvider } from "./provider";
import { need } from "./wire";

const fields = ["DB", "APNS_TEAM_ID", "APNS_KEY_ID", "APNS_PRIVATE_KEY", "APNS_SANDBOX_KEY_ID",
    "APNS_SANDBOX_PRIVATE_KEY", "APNS_PRODUCTION_KEY_ID",
    "APNS_PRODUCTION_PRIVATE_KEY", "APNS_TOKEN_ENCRYPTION_KEY",
    "DJCONNECT_RELAY_SECRET", "APNS_ENVIRONMENT", "APNS_TOPIC_IOS", "APNS_TOPIC_MACOS", "APNS_TOPIC_WATCHOS"] as const;
export interface SurfaceServiceOptions {
    env: AppEnv;
    now?: () => number;
    fetcher?: typeof fetch;
    isCurrent?: () => boolean;
    /** Negative-only mode; the separate native production router verifies provenance. */
    nativeHistoricalNegative?: true;
}
export interface SurfaceService {
    matches(env: AppEnv): boolean;
    handle(request: Request, env?: AppEnv): Promise<Response>;
    close(): void;
}
export function createSurfaceService(options: SurfaceServiceOptions): SurfaceService {
    const originalEnv = options.env, originalNow = options.now, originalFetch = options.fetcher, originalCurrent = options.isCurrent, originalNegative = options.nativeHistoricalNegative;
    const env = Object.freeze(Object.fromEntries(fields.map(name => [name, originalEnv[name]]))) as unknown as AppEnv;
    const time = originalNow ?? Date.now, transport = originalFetch ?? fetch;
    let closed = false, highWater = 0;
    const providers = new Map<ApnsEnvironment, SurfaceProvider>();
    const same = (candidate: AppEnv) => fields.every(name => candidate[name] === env[name]);
    const active = () => {
        let valid = false;
        try { valid = !closed && options.env === originalEnv && options.now === originalNow &&
            options.fetcher === originalFetch && options.isCurrent === originalCurrent && options.nativeHistoricalNegative === originalNegative &&
            (originalCurrent?.() ?? true) && !closed && same(originalEnv); } catch { valid = false; }
        if (!valid) closed = true; // Once observed retired, this service generation stays retired.
        return valid;
    };
    const guard = (candidate: AppEnv = originalEnv) => {
        need(active() && same(candidate) && active(), "surface_service_unavailable", 503);
    };
    const clock = () => {
        guard(); let value: number;
        try { value = time(); } catch(error) { closed = true; throw error; }
        const qualified = Number.isSafeInteger(value) && value >= highWater && value >= 0;
        if (!qualified) closed = true;
        need(qualified, "surface_clock_unqualified", 503);
        guard(); highWater = value; return value;
    };
    return {
        matches(candidate) { try { return active() && same(candidate) && active(); } catch { return false; } },
        async handle(request, candidate = originalEnv) {
            const signal = request.signal;
            guard(candidate);
            const now = () => { guard(candidate); return clock(); };
            // One lazy authorizer per signed recipient environment. Revocation,
            // status and operator withdrawal never require a usable APNs key.
            const authorizeProvider = async (environment: ApnsEnvironment) => {
                guard(candidate);
                let provider = providers.get(environment);
                if (!provider) {
                    const credentials = apnsProviderCredentials(env, environment);
                    need(credentials, "surface_provider_not_admitted", 503);
                    provider = openRealmProvider(environment, credentials, clock);
                    providers.set(environment, provider);
                }
                const result = await provider.authorizeProvider();
                guard(candidate); return result;
            };
            const fetcher: typeof fetch = async (input, init) => {
                guard(candidate);
                const response = await transport(input, init);
                guard(candidate); return response;
            };
            const path = new URL(request.url).pathname;
            const issuer = path === "/v1/push/surface/issuer" || path.startsWith("/v1/push/surface/issuer/");
            const enrollment = path === ENROLLMENT_PREFIX.slice(0, -1) || path.startsWith(ENROLLMENT_PREFIX);
            const handler = enrollment ? createSurfaceEnrollment({ env, now,
                isCurrent: () => { guard(candidate); return true; } }) :
                issuer ? createSurfaceIssuer({ env, now, admittedProfiles: [] }) :
                createSurfacePushHandler({ db: env.DB, encryptionKey: env.APNS_TOKEN_ENCRYPTION_KEY,
                    authorizeProvider, fetcher, now, activityProfiles: [], nativeHistoricalNegative: originalNegative });
            const response = await handler(request);
            guard(candidate);
            need(!signal.aborted, "surface_operation_cancelled", 409);
            return response;
        },
        close() {
            closed = true;
            for (const provider of providers.values()) provider.close();
            providers.clear();
        },
    };
}

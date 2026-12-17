import { sha256Hex } from "./crypto";
import { diagnostics, listRegistrations, revokeToken } from "./handlers/admin";
import { issueBootstrapProofHandler, issueInstallTokenHandler, issuePairingBootstrapProofHandler, rotateInstallTokenHandler } from "./handlers/install";
import { readOrdinaryPushRegistrationStatus, registerDevice, sendDeviceTestPush, sendPushEvent, unregisterDevice } from "./handlers/push";
import { errorJson, HttpError, json } from "./http";
import { purgePushDeliveryDiagnostics, recordApiDiagnostic } from "./repository";
import { RELEASE_SOURCE_SHA, RELEASE_VERSION } from "./releaseMetadata";
import type { AppEnv } from "./types";
import { dispatchRendezvousRequest } from "./rendezvous/dispatch";
import { dispatchSurfaceRequest } from "./surface-push/dispatch";
import { dispatchInstallationSurfaceRequest } from "./native-push/installation-surface-dispatch";
import { dispatchNativeInstallationRequest } from "./native-push/installation-dispatch";
import { createProjectCatalogWriterHttp } from "./native-push/project-release-writer-http";
import { projectReleaseAuthority } from "./native-push/project-release-runtime";
import { dispatchOrdinaryAskDJRequest } from "./ordinary-alerts/ask-dj-outbound";
import { dispatchOrdinaryAlertConsentRequest } from "./ordinary-alerts/runtime";
import { dispatchOrdinaryActivityKitRequest } from "./live-activity/ordinary-runtime";
import { dispatchPrivateReceivingRequest } from "./host-wake-receiving/dispatch";
import { dispatchAppMoment } from "./watch-moment/dispatch";
import { dispatchPortablePairedMomentsRequest } from "./watch-moment/portable-composition";
export { AppMomentCoreAuthority } from "./watch-moment/core-authority";
export { AppMomentCallbackSigner } from "./watch-moment/callback-signer";

type RouteHandler = (request: Request, env: AppEnv, ctx: ExecutionContext, url: URL) => Promise<Response>;

const routes: Array<{ method: string; path: string; handler: RouteHandler }> = [
	{
		method: "GET",
		path: "/v1/admin/diagnostics",
		handler: (request, env, _ctx, url) => diagnostics(request, env, url),
	},
	{
		method: "GET",
		path: "/v1/admin/registrations",
		handler: (request, env, _ctx, url) => listRegistrations(request, env, url),
	},
	{
		method: "POST",
		path: "/v1/operator/install-token/revoke",
		handler: (request, env) => revokeToken(request, env),
	},
	{
		method: "POST",
		path: "/v1/install/bootstrap-proof",
		handler: (request, env) => issueBootstrapProofHandler(request, env),
	},
	{
		method: "POST",
		path: "/v1/pairing/bootstrap-proof",
		handler: (request, env) => issuePairingBootstrapProofHandler(request, env),
	},
	{
		method: "POST",
		path: "/v1/install/token",
		handler: (request, env) => issueInstallTokenHandler(request, env),
	},
	{
		method: "POST",
		path: "/v1/install/rotate",
		handler: (request, env) => rotateInstallTokenHandler(request, env),
	},
	{
		method: "POST",
		path: "/v1/push/register",
		handler: (request, env) => registerDevice(request, env),
	},
	{
		method: "POST",
		path: "/v1/push/registration/status",
		handler: (request, env) => readOrdinaryPushRegistrationStatus(request, env),
	},
	{
		method: "POST",
		path: "/v1/push/unregister",
		handler: (request, env) => unregisterDevice(request, env),
	},
	{
		method: "POST",
		path: "/v1/push/test",
		handler: (request, env) => sendDeviceTestPush(request, env),
	},
	{
		method: "POST",
		path: "/v1/push/event",
		handler: (request, env, ctx) => sendPushEvent(request, env, ctx),
	},
];

export default {
	async scheduled(_controller, env): Promise<void> {
		await purgePushDeliveryDiagnostics(env.DB);
	},
	async fetch(request, env, ctx): Promise<Response> {
		const catalogEndpoint = "https://api.djconnect.dev/v1/internal/apple-project-release-catalog";
		if (request.url === catalogEndpoint) {
			const configured = env as Env & { PROJECT_RELEASE_CATALOG_AUTHORITY?: string };
			const authority = projectReleaseAuthority(configured);
			const db = env.DB;
			if (!authority) return json({error: "not_found"}, {status: 404});
			return createProjectCatalogWriterHttp(db, authority, catalogEndpoint,
				() => env.DB === db && projectReleaseAuthority(configured) === authority)(request);
		}
		const nativeSurface = dispatchInstallationSurfaceRequest(request, env);
		if (nativeSurface) return await nativeSurface;
		const ordinaryAlerts = dispatchOrdinaryAlertConsentRequest(request, env);
		if (ordinaryAlerts) return await ordinaryAlerts;
		const ordinaryAskDJ = dispatchOrdinaryAskDJRequest(request, env);
		if (ordinaryAskDJ) return await ordinaryAskDJ;
		const nativeInstallation = dispatchNativeInstallationRequest(request, env);
		if (nativeInstallation) return await nativeInstallation;
		const ordinaryActivity = dispatchOrdinaryActivityKitRequest(request, env);
		if (ordinaryActivity) return await ordinaryActivity;
		const privateReceiving = dispatchPrivateReceivingRequest(request, env, Date.now, fetch);
		if (privateReceiving) return await privateReceiving;
		const portableMoments = dispatchPortablePairedMomentsRequest(request, env);
		if (portableMoments) return await portableMoments;
		const moment = dispatchAppMoment(request, env);
		if (moment) return await moment;
		const issuerUnavailable = await dispatchSurfaceRequest(request, env);
		if (issuerUnavailable) return issuerUnavailable;
		const rendezvousUnavailable = await dispatchRendezvousRequest(request, env);
		if (rendezvousUnavailable) return rendezvousUnavailable;
		const appEnv = env as AppEnv;
		const url = new URL(request.url);
		let routePath = url.pathname;
		try {
			const response = await route(request, appEnv, ctx);
			routePath = routePathFor(request.method, url.pathname);
			ctx.waitUntil(recordApiDiagnostic(appEnv.DB, {
				method: request.method,
				route: routePath,
				status: response.status,
			}));
			return response;
		} catch (error) {
			if (error instanceof HttpError) {
				const response = errorJson(request, error.code, { status: error.status });
				ctx.waitUntil(recordApiDiagnostic(appEnv.DB, {
					method: request.method,
					route: routePathFor(request.method, url.pathname),
					status: response.status,
					error_code: error.code,
				}));
				return response;
			}
			console.error(JSON.stringify({ level: "error", message: "unhandled_error" }));
			const response = errorJson(request, "internal_error", { status: 500 });
			ctx.waitUntil(recordApiDiagnostic(appEnv.DB, {
				method: request.method,
				route: routePathFor(request.method, url.pathname),
				status: response.status,
				error_code: "internal_error",
			}));
			return response;
		}
	},
} satisfies ExportedHandler<Env>;

async function route(request: Request, env: AppEnv, ctx: ExecutionContext): Promise<Response> {
	const url = new URL(request.url);
	if (request.method === "GET" && url.pathname === "/health") {
		return json({
			ok: true,
			service: "djconnect-api",
			version: RELEASE_VERSION,
			release_sha: RELEASE_SOURCE_SHA,
			runtime: "cloudflare_worker",
		});
	}

	const match = routes.find((candidate) => candidate.method === request.method && candidate.path === url.pathname);
	if (match) {
		return match.handler(request, env, ctx, url);
	}

	throw new HttpError(404, "not_found");
}

function routePathFor(method: string, pathname: string): string {
	const match = routes.find((candidate) => candidate.method === method && candidate.path === pathname);
	if (match) return match.path;
	if (method === "GET" && pathname === "/health") return "/health";
	return "unmatched";
}

export async function tokenHashForTest(token: string): Promise<string> {
	return sha256Hex(token);
}

export { RequestAdmission, AllocationBudget, AllocationIndex, EnrollmentCoordinator, BudgetedTransactionCoordinator } from "./rendezvous/coordinators";

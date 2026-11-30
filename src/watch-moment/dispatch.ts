import type { Fetcher } from "../apns";
import { findInstallTokenByBearer } from "../repositories/installTokens";
import type { AppEnv } from "../types";
import type { HttpAction } from "./http";
import { createVerifiedAppMomentDispatch, type MomentProducer } from "./producer-proof";
import { canonical, need, VERSION, type MomentEvent } from "./wire";

const prefix = "/v1/push/moments/";
const limits = Object.freeze({ capacity: 4096, installationCapacity: 512, recipientBurst: 10 });
const handleHeaders = { "cache-control": "no-store", "x-content-type-options": "nosniff" };

export interface ProducerEnrollment {
	installation: string;
	credentialID: string;
	audience: string;
	generation: number;
	expiresAt: number;
	publicKeySPKI: Uint8Array<ArrayBuffer>;
	callbackBinding: string;
}

export interface MomentAuthorityBinding {
	resolveMomentProducer(installation: string, credentialID: string): Promise<ProducerEnrollment | null>;
	signMomentPublication(enrollment: ProducerEnrollment, event: Readonly<MomentEvent>,
		challenge: string, action: HttpAction, deadline: number): Promise<Uint8Array<ArrayBuffer>>;
}

type MomentEnvironment = AppEnv & { MOMENT_CORE_AUTHORITY?: MomentAuthorityBinding };

function sameEnrollment(a: ProducerEnrollment, b: ProducerEnrollment | null) {
	return b !== null && canonical([a.installation, a.credentialID, a.audience, a.generation, a.expiresAt, a.callbackBinding]) ===
		canonical([b.installation, b.credentialID, b.audience, b.generation, b.expiresAt, b.callbackBinding]) &&
		b.publicKeySPKI instanceof Uint8Array && b.publicKeySPKI.length === a.publicKeySPKI.length &&
		a.publicKeySPKI.every((value, index) => value === b.publicKeySPKI[index]);
}

/** Private-purpose ingress, closed unless an admitted service binding owns Core enrollment and the return path. */
export function dispatchAppMoment(request: Request, environment: unknown, now: () => number = Date.now,
	fetcher: Fetcher = fetch): Promise<Response> | undefined {
	const url = new URL(request.url);
	if (!url.pathname.startsWith(prefix)) return undefined;
	const clientType = url.pathname.slice(prefix.length);
	if ((clientType !== "ios" && clientType !== "macos") || url.search || url.hash) {
		return Promise.resolve(Response.json({ version: VERSION, error: "moment_route" }, { status: 404, headers: handleHeaders }));
	}
	const env = environment as MomentEnvironment;
	const authority = env.MOMENT_CORE_AUTHORITY;
	if (!authority) {
		return Promise.resolve(Response.json({ version: VERSION, error: "moment_unavailable" }, { status: 503, headers: handleHeaders }));
	}
	return createVerifiedAppMomentDispatch(env, clientType, async (incoming, signal): Promise<MomentProducer> => {
		const bearer = /^Bearer (djci_[A-Za-z0-9_-]{43})$/.exec(incoming.headers.get("authorization") ?? "")?.[1];
		need(bearer && !signal.aborted, "moment_install_auth", 401);
		const credential = await findInstallTokenByBearer(env.DB, bearer);
		need(credential && !signal.aborted, "moment_install_auth", 401);
		const enrolled = await authority.resolveMomentProducer(credential.ha_install_id, credential.id);
		need(enrolled && enrolled.installation === credential.ha_install_id && enrolled.credentialID === credential.id &&
			Number.isSafeInteger(enrolled.generation) && enrolled.generation > 0 &&
			Number.isSafeInteger(enrolled.expiresAt) && now() < enrolled.expiresAt &&
			/^[a-f0-9]{64}$/.test(enrolled.callbackBinding) &&
			enrolled.publicKeySPKI instanceof Uint8Array && enrolled.publicKeySPKI.length === 91 &&
			!signal.aborted, "moment_producer", 403);
		const original = Object.freeze({ ...enrolled, publicKeySPKI: new Uint8Array(enrolled.publicKeySPKI) });
		const publicKey = await crypto.subtle.importKey("spki", original.publicKeySPKI,
			{ name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
		function assertCurrent() {
			need(!incoming.signal.aborted && now() < original.expiresAt, "moment_producer", 403);
		}
		const stillEnrolled = async (checkSignal: AbortSignal) => {
			assertCurrent();
			const currentCredential = await findInstallTokenByBearer(env.DB, bearer);
			need(currentCredential?.id === credential.id && currentCredential.ha_install_id === original.installation &&
				!checkSignal.aborted, "moment_install_auth", 401);
			const currentEnrollment = await authority.resolveMomentProducer(original.installation, original.credentialID);
			need(sameEnrollment(original, currentEnrollment) && !checkSignal.aborted, "moment_producer", 403);
			assertCurrent();
		};
		return {
			installation: original.installation, audience: original.audience, publicKey, assertCurrent,
			async signCurrentPublication(event, challenge, action, deadline, readSignal) {
				need(action === "send" && deadline <= original.expiresAt, "moment_producer", 403);
				await stillEnrolled(readSignal);
				const signature = await authority.signMomentPublication(original, event, challenge, action, deadline);
				await stillEnrolled(readSignal);
				return signature;
			},
		};
	}, limits, now, fetcher)(request);
}

import { base64Url, sha256Hex } from "../crypto";
import type { Fetcher } from "../apns";
import type { AppEnv, ClientType } from "../types";
import { createMomentHttpHandler, type HttpAction } from "./http";
import { existingRelaySender } from "./relay";
import { boundedWork, momentAlertTopics, type Admission, type MomentPorts } from "./service";
import type { MomentRegistration } from "./store";
import { canonical, CATEGORY, need, type MomentEvent } from "./wire";

export interface MomentProducer {
	/** Resolved independently by the receiving service, never from request JSON. */
	installation: string;
	audience: string;
	publicKey: CryptoKey;
	assertCurrent(): void;
	/** The enrolled Core owner signs only after re-reading its original Moment. */
	signCurrentPublication(event: Readonly<MomentEvent>, challenge: string,
		action: HttpAction, deadline: number, signal: AbortSignal): Promise<Uint8Array<ArrayBuffer>>;
}

interface VerifiedPorts extends Omit<MomentPorts, "admit"> {
	resolveProducer(request: Request, signal: AbortSignal): Promise<MomentProducer | null>;
	admitRecipient(event: Readonly<MomentEvent>, action: "send" | "cancel", signal: AbortSignal): Promise<Admission>;
}

export function momentProducerTranscript(audience: string, eventHash: string, challenge: string,
	action: HttpAction, deadline: number): Uint8Array<ArrayBuffer> {
	return new Uint8Array(new TextEncoder().encode(canonical(["DJC-MOMENT-CORE-PUBLICATION-V1", audience,
		eventHash, challenge, action, deadline])));
}

/** Compose the original Core proof with separately authorized recipient admission.
 * No incoming credential or request-provided key can supply the producer port. */
export function createVerifiedMomentHandler(ports: VerifiedPorts, clientType: ClientType) {
	return createMomentHttpHandler(async (request, event, action, _bytes, signal) => {
		const producer = await boundedWork(ports.resolveProducer(request, signal), signal);
		need(producer && producer.installation === event.ha_install_id &&
			/^[!-~]{1,160}$/.test(producer.audience) && producer.publicKey.type === "public" &&
			producer.publicKey.algorithm.name === "ECDSA" &&
			(producer.publicKey.algorithm as { namedCurve?: string }).namedCurve === "P-256", "moment_producer", 403);
		const eventHash = await sha256Hex(canonical(event));
		need(!signal.aborted, "moment_cancelled", 409);
		const key = producer.publicKey, audience = producer.audience;
		const assertProducerCurrent = () => {
			const result: unknown = producer.assertCurrent();
			if (result instanceof Promise) void result.catch(() => {});
			need(result === undefined, "moment_producer", 403);
		};
		assertProducerCurrent();
		return {
			db: ports.db, limits: ports.limits, now: () => ports.now(), send: ports.send,
			assertCurrent(admission, mode) {
				assertProducerCurrent();
				return ports.assertCurrent(admission, mode);
			},
			async admit(original, mode, readSignal) {
				assertProducerCurrent();
				need(!readSignal.aborted && canonical(original) === canonical(event), "moment_producer", 403);
				const challenge = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
				const start = ports.now(), deadline = Math.min(start + 5000, original.expires_at_ms);
				need(Number.isSafeInteger(start) && deadline > start, "moment_expired", 409);
				const transcript = momentProducerTranscript(audience, eventHash, challenge, action, deadline);
				const signature = await boundedWork(producer.signCurrentPublication(original, challenge, action, deadline, readSignal), readSignal);
				need(signature instanceof Uint8Array && signature.length === 64 &&
					await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, transcript), "moment_producer", 403);
				const recipient = await boundedWork(ports.admitRecipient(original, mode, readSignal), readSignal);
				const at = ports.now();
				assertProducerCurrent();
				need(Number.isSafeInteger(at) && at >= start && at < deadline &&
					!readSignal.aborted && recipient.event_hash === eventHash, "moment_producer", 403);
				return recipient;
			},
		};
	}, clientType);
}

/** Content-free iOS/macOS alerts read their actual recipient directly from D1.
 * The ingress still needs an independently enrolled Core producer. */
export function createVerifiedAppMomentDispatch(
	env: AppEnv, clientType: "ios" | "macos", resolveProducer: VerifiedPorts["resolveProducer"],
	limits: MomentPorts["limits"], now: MomentPorts["now"] = Date.now, fetcher: Fetcher = fetch,
) {
	const topic = momentAlertTopics[clientType];
	const unclaimedMacRecipient = async (installation:string,device:string) => {
		if (clientType!=="macos") return;
		const decision=await env.DB.prepare("SELECT 1 FROM ordinary_alert_consent_receipts WHERE ha_install_id=? AND device_id=? AND channel=?")
			.bind(installation,device,CATEGORY).first();
		need(!decision,"moment_opt_out",403);
	};
	const legacySender=existingRelaySender(env,now,fetcher);
	const handler = createVerifiedMomentHandler({
		db: env.DB, resolveProducer, limits, now,
		send: (registration,payload,ctx)=>legacySender(registration,payload,{...ctx,async beforeFetch(){
			const admitted=await ctx.beforeFetch();
			await unclaimedMacRecipient(registration.ha_install_id,registration.device_id);
			return admitted;
		}}),
		assertCurrent() { /* Recipient currentness is fenced in the final D1 query. */ },
		async admitRecipient(event, action, signal) {
			need(action === "send" && new RegExp(`^djconnect-${clientType}-[A-Za-z0-9]{12}$`).test(event.device_id),
				"moment_recipient", 403);
			await unclaimedMacRecipient(event.ha_install_id,event.device_id);
			const result = await env.DB.prepare(`SELECT * FROM registrations
				WHERE ha_install_id=? AND moment_owner_hash=? AND device_id=? AND client_type=?
				AND topic=? AND app_bundle_id=? AND disabled=0 AND invalid=0 LIMIT 2`)
				.bind(event.ha_install_id, event.ha_user_hash, event.device_id, clientType, topic, topic)
				.all<MomentRegistration>();
			need(!signal.aborted && result.results.length === 1, "moment_recipient", 403);
			const original = result.results[0];
			const eligibleSince = original.moment_opt_in_at_ms, optIn = original.moment_opt_in_id;
			let categories: unknown;
			try { categories = JSON.parse(original.categories_json); } catch { /* Denied below. */ }
			need(Array.isArray(categories) && categories.includes(CATEGORY) &&
				typeof optIn === "string" && /^[a-f0-9]{32}$/.test(optIn) &&
				typeof eligibleSince === "number" && Number.isSafeInteger(eligibleSince) && eligibleSince > 0,
				"moment_opt_out", 403);
			const [eventHash, recipient, registration] = await Promise.all([
				sha256Hex(canonical(event)),
				sha256Hex(canonical([event.ha_install_id, event.ha_user_hash, event.device_id, clientType])),
				sha256Hex(canonical([original.id, original.apns_token_hash, original.apns_environment,
					topic, optIn, eligibleSince])),
			]);
			need(!signal.aborted, "moment_cancelled", 409);
			return { event_hash: eventHash, recipient_binding: recipient, registration_binding: registration,
				eligible_since_ms: eligibleSince, expires_at_ms: event.expires_at_ms, registration: original };
		},
	}, clientType);
	return (request: Request) => handler(request, "send");
}

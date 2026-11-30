import { base64Url, sha256Hex } from "../crypto";
import type { ClientType } from "../types";
import { createMomentHttpHandler, type HttpAction } from "./http";
import { boundedWork, type Admission, type MomentPorts } from "./service";
import { canonical, need, type MomentEvent } from "./wire";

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

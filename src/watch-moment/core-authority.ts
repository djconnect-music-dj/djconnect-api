import { WorkerEntrypoint } from "cloudflare:workers";
import type { Fetcher } from "../apns";
import { base64Url, sha256Hex } from "../crypto";
import { parseStrictJson } from "../surface-push/wire";
import type { MomentAuthorityBinding, ProducerEnrollment } from "./dispatch";
import type { HttpAction } from "./http";
import { canonical, decodeEvent, need, type MomentEvent } from "./wire";

const proofPath = "/api/djconnect/v1/push/moments/proof";
export const momentCallbackDomain = "DJC-APP-MOMENT-CALLBACK-V1\0";
const identifier = /^[A-Za-z0-9_-]{1,160}$/;

interface CoreAuthorityEnv {
	DB: D1Database;
	MOMENT_CALLBACK_SIGNER?: {
		/** Separate production custody. This binding never serves HTTP requests. */
		signMomentCallback(keyID: string, origin: string,
			transcript: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>>;
	};
}

interface EnrollmentRow {
	installation: string;
	credential_id: string;
	audience: string;
	generation: number;
	expires_at_ms: number;
	core_public_spki: string;
	callback_origin: string;
	callback_signer_id: string;
}

function callbackBinding(row: EnrollmentRow) {
	return sha256Hex(canonical([row.callback_origin, row.callback_signer_id]));
}

function decode64(value: string, size: number) {
	need(value.length === Math.ceil(size * 4 / 3) && /^[A-Za-z0-9_-]+$/.test(value), "moment_producer", 403);
	const decoded = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
	need(decoded.length === size && base64Url(decoded.buffer) === value, "moment_producer", 403);
	return decoded;
}

async function readProof(response: Response) {
	need(response.status === 200 && response.headers.get("content-type")?.split(";")[0] === "application/json",
		"moment_producer", 403);
	const reader = response.body?.getReader();
	need(reader, "moment_producer", 403);
	const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
	let count = 0, raw = "";
	try {
		for (;;) {
			const { value, done } = await reader.read();
			if (done) break;
			count += value.length;
			need(count <= 256, "moment_producer", 403);
			raw += decoder.decode(value, { stream: true });
		}
		raw += decoder.decode();
		const parsed = parseStrictJson(raw);
		need(parsed && typeof parsed === "object" && Object.keys(parsed).length === 1 &&
			"signature" in parsed && typeof parsed.signature === "string", "moment_producer", 403);
		return decode64(parsed.signature, 64);
	} finally { void reader.cancel().catch(() => {}); }
}

/** The origin and keys come exclusively from the enrolled producer registry. */
export function createMomentCoreAuthority(env: CoreAuthorityEnv, now: () => number = Date.now,
	fetcher: Fetcher = fetch): MomentAuthorityBinding {
	async function lookup(installation: string, credentialID: string) {
		if (!identifier.test(installation) || !identifier.test(credentialID)) return null;
		return env.DB.prepare(`SELECT producer.* FROM app_moment_producers AS producer
			JOIN install_tokens AS token ON token.id=producer.credential_id AND token.ha_install_id=producer.installation
			WHERE producer.installation=? AND producer.credential_id=? AND producer.withdrawn=0
			AND producer.expires_at_ms>? AND token.disabled=0`)
			.bind(installation, credentialID, now()).first<EnrollmentRow>();
	}
	return {
		async resolveMomentProducer(installation, credentialID) {
			if (!env.MOMENT_CALLBACK_SIGNER) return null;
			const row = await lookup(installation, credentialID);
			return row && { installation, credentialID, audience: row.audience, generation: row.generation,
				expiresAt: row.expires_at_ms, publicKeySPKI: decode64(row.core_public_spki, 91),
				callbackBinding: await callbackBinding(row) };
		},
		async signMomentPublication(original, event, challenge, action, deadline) {
			const signer = env.MOMENT_CALLBACK_SIGNER, e = decodeEvent(event);
			const row = await lookup(original.installation, original.credentialID);
			need(signer && row && row.generation === original.generation && row.audience === original.audience &&
				row.expires_at_ms === original.expiresAt && row.core_public_spki === base64Url(original.publicKeySPKI.buffer) &&
				await callbackBinding(row) === original.callbackBinding &&
				e.ha_install_id === original.installation && action === "send" && /^[A-Za-z0-9_-]{43}$/.test(challenge) &&
				Number.isSafeInteger(deadline) && deadline <= Math.min(row.expires_at_ms, e.expires_at_ms) &&
				deadline > now() && deadline <= now() + 5000 && identifier.test(row.callback_signer_id), "moment_producer", 403);
			const origin = new URL(row.callback_origin);
			need(origin.origin === row.callback_origin && origin.protocol === "https:" && !origin.port &&
				/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(origin.hostname) && /[a-z]/.test(origin.hostname),
				"moment_producer", 403);
			const body = canonical({ event: e, challenge, action, deadline_ms: deadline, generation: row.generation });
			const transcript = new Uint8Array(new TextEncoder().encode(momentCallbackDomain + body));
			const signature = await signer.signMomentCallback(row.callback_signer_id, origin.origin, transcript);
			need(canonical(await lookup(original.installation, original.credentialID)) === canonical(row),
				"moment_producer", 403);
			const remaining = deadline - now();
			need(signature instanceof Uint8Array && signature.length === 64 && remaining > 0 && remaining <= 5000,
				"moment_producer", 403);
			const response = await fetcher(origin.origin + proofPath, { method: "POST", body,
				headers: { "content-type": "application/json", "X-DJConnect-Moment-Callback": base64Url(new Uint8Array(signature).buffer) },
				redirect: "manual", signal: AbortSignal.timeout(remaining) });
			const proof = await readProof(response);
			need(now() < deadline, "moment_producer", 403);
			return proof;
		},
	};
}

/** Nameable only as a protected Worker service binding. */
export class AppMomentCoreAuthority extends WorkerEntrypoint<CoreAuthorityEnv> implements MomentAuthorityBinding {
	resolveMomentProducer(installation: string, credentialID: string) {
		return createMomentCoreAuthority(this.env).resolveMomentProducer(installation, credentialID);
	}
	signMomentPublication(original: ProducerEnrollment, event: Readonly<MomentEvent>, challenge: string,
		action: HttpAction, deadline: number) {
		return createMomentCoreAuthority(this.env).signMomentPublication(original, event, challenge, action, deadline);
	}
}

import { WorkerEntrypoint } from "cloudflare:workers";
import { base64Url } from "../crypto";
import { parseStrictJson } from "../surface-push/wire";
import { momentCallbackDomain } from "./core-authority";
import { canonical, decodeEvent, need } from "./wire";

interface CallbackSignerEnv { MOMENT_CALLBACK_SIGNING_ASSIGNMENTS?: string }
interface Assignment {
	key_id: string;
	installation: string;
	origin: string;
	generation: number;
	expires_at_ms: number;
	private_key_pkcs8: string;
}

export function createMomentCallbackSigner(env: CallbackSignerEnv, now: () => number = Date.now) {
	return async (keyID: string, origin: string, transcript: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> => {
		const config = env.MOMENT_CALLBACK_SIGNING_ASSIGNMENTS;
		need(typeof config === "string" && config.length < 32768 && transcript instanceof Uint8Array &&
			transcript.length > momentCallbackDomain.length && transcript.length <= 4096, "moment_signer", 403);
		const list = parseStrictJson(config);
		need(Array.isArray(list), "moment_signer", 403);
		const matches = list.filter((item): item is Assignment =>
			item !== null && typeof item === "object" && item.key_id === keyID && item.origin === origin);
		need(matches.length === 1, "moment_signer", 403);
		const assignment = matches[0];
		const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
		const raw = decoder.decode(transcript);
		need(raw.startsWith(momentCallbackDomain), "moment_signer", 403);
		const parsed = parseStrictJson(raw.slice(momentCallbackDomain.length));
		need(parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) &&
			Object.keys(parsed).length === 5 && raw === momentCallbackDomain + canonical(parsed),
			"moment_signer", 403);
		const body = parsed as Record<string, unknown>;
		const event = decodeEvent(body.event);
		const start = now();
		const deadline = body.deadline_ms;
		need(event.ha_install_id === assignment.installation && body.action === "send" &&
			typeof body.challenge === "string" && /^[A-Za-z0-9_-]{43}$/.test(body.challenge) &&
			Number.isSafeInteger(assignment.generation) && assignment.generation > 0 && body.generation === assignment.generation &&
			Number.isSafeInteger(assignment.expires_at_ms) && typeof deadline === "number" && Number.isSafeInteger(deadline) &&
			deadline > start && deadline <= Math.min(event.expires_at_ms, assignment.expires_at_ms, start + 5000),
			"moment_signer", 403);
		const pkcs8 = assignment.private_key_pkcs8;
		need(typeof pkcs8 === "string" && /^[A-Za-z0-9_-]{1,256}$/.test(pkcs8), "moment_signer", 403);
		const decoded = Uint8Array.from(atob(pkcs8.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
		need(base64Url(decoded.buffer) === pkcs8, "moment_signer", 403);
		const key = await crypto.subtle.importKey("pkcs8", decoded, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
		const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, transcript));
		need(now() >= start && now() < deadline && signature.length === 64, "moment_signer", 403);
		return signature;
	};
}

export class AppMomentCallbackSigner extends WorkerEntrypoint<CallbackSignerEnv> {
	signMomentCallback(keyID: string, origin: string, transcript: Uint8Array<ArrayBuffer>) {
		return createMomentCallbackSigner(this.env)(keyID, origin, transcript);
	}
}

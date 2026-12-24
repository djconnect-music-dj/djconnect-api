import { env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import schema from "../src/watch-moment/schema.sql?raw";
import ledgerMigration from "../migrations/0020_watch_moment_operations.sql?raw";
import installMigration from "../migrations/0002_install_tokens.sql?raw";
import producerMigration from "../migrations/0022_app_moment_producers.sql?raw";
import { base64Url, encryptSecret, sha256Hex } from "../src/crypto";
import { buildMomentNotification } from "../src/watch-moment/payload";
import { existingRelaySender, type Sender } from "../src/watch-moment/relay";
import { createMomentTransport, type Admission, type MomentPorts } from "../src/watch-moment/service";
import { canonical, CATEGORY, decodeEvent, readEvent, VERSION, type MomentEvent } from "../src/watch-moment/wire";
import type { AppEnv, ClientType } from "../src/types";
import { createMomentHttpHandler } from "../src/watch-moment/http";
import { createVerifiedMomentHandler, momentProducerTranscript } from "../src/watch-moment/producer-proof";
import { dispatchAppMoment, type MomentAuthorityBinding } from "../src/watch-moment/dispatch";
import { createMomentCoreAuthority } from "../src/watch-moment/core-authority";
import { createMomentCallbackSigner } from "../src/watch-moment/callback-signer";
import { issueInstallToken } from "../src/repositories/installTokens";
import type { MomentRegistration } from "../src/watch-moment/store";
import { MomentError } from "../src/watch-moment/wire";
import proposal from "../docs/push/watch-moment-alert-proposal-v1.json";

const NOW = proposal.shared_synthetic_fixture.now_ms;
const signal = () => new AbortController().signal;
const key = btoa("0123456789abcdef0123456789abcdef");
const event = (overrides: Partial<MomentEvent> = {}): MomentEvent => ({ ...proposal.shared_synthetic_fixture.event,
	version: VERSION, event_type: "dj_moment_published", ...overrides });
let registration: MomentRegistration;
let now: number, allowed: boolean, admittedUntil: number, eligibleSince: number, registrationBinding: string, recipientBinding: string;
let publications: Map<string, string>;
const publish = (overrides: Partial<MomentEvent> = {}) => {
	const value = event({ ...(overrides.event_id ? { moment_id: "moment-" + overrides.event_id } : {}), ...overrides });
	publications.set(value.event_id, canonical(value)); return value;
};

function setup(overrides: Partial<MomentPorts> = {}, clientType:ClientType="ios") {
	const send = vi.fn<Sender>(async (_r, _body, context) => { await context.beforeFetch(); return { status: 200 }; });
	const ports: MomentPorts = { db: env.DB, now: () => now,
		async admit(e) {
			if (publications.get(e.event_id) !== canonical(e)) throw Error("synthetic publication not admitted");
			return { event_hash: await sha256Hex(canonical(e)), recipient_binding: recipientBinding,
				registration_binding: registrationBinding, eligible_since_ms: eligibleSince,
				expires_at_ms: admittedUntil, registration };
		},
		assertCurrent(_admission: Admission, action) { if (!allowed && action !== "cancel") throw Error("synthetic currentness revoked"); },
		send, limits: { capacity: 64, installationCapacity: 32, recipientBurst: 10 }, ...overrides };
	return { service: createMomentTransport(ports, clientType), send, ports };
}

describe("Watch Moment transport — actual local SQLite, synthetic original authority/provider", () => {
	beforeAll(async () => {
		const sql = (source: string) => source.replace(/^--.*$/gm, "").trim();
		expect(sql(ledgerMigration)).toBe(sql(schema));
		for (const part of sql(ledgerMigration).split(";").map(v => v.trim()).filter(Boolean)) {
			await env.DB.prepare(part).run();
		}
		for (const part of sql(installMigration + "\n" + producerMigration).split(";").map(v => v.trim()).filter(Boolean)) {
			await env.DB.prepare(part).run();
		}
		await env.DB.prepare(`CREATE TABLE registrations(id TEXT PRIMARY KEY,apns_token_hash TEXT,ha_install_id TEXT,ha_user_hash TEXT,
		 device_id TEXT,topic TEXT,apns_environment TEXT,disabled INTEGER,invalid INTEGER,last_error_code TEXT,
		 client_type TEXT,app_bundle_id TEXT,categories_json TEXT,apns_token_ciphertext TEXT,apns_token_nonce TEXT,
		 moment_opt_in_id TEXT,moment_opt_in_at_ms INTEGER,moment_owner_hash TEXT)`).run();
	});
	beforeEach(async () => {
		await env.DB.exec("DELETE FROM watch_moment_operations; DELETE FROM registrations; DELETE FROM app_moment_producers; DELETE FROM install_tokens");
		now = NOW; allowed = true; eligibleSince = NOW - 1000; admittedUntil = NOW + 60_000; registrationBinding = "c".repeat(64); publications = new Map();
		recipientBinding = "b".repeat(64);
		const encrypted = await encryptSecret("e".repeat(64), key);
		registration = { id: "example-registration", ha_install_id: "example-install", ha_user_hash: "a".repeat(64), device_id: "example-watch", client_type: "ios",
			apns_token_hash: await sha256Hex("e".repeat(64)), apns_token: null, apns_token_ciphertext: encrypted.ciphertext, apns_token_nonce: encrypted.nonce,
			apns_token_key_version: encrypted.keyVersion, apns_environment: "sandbox", topic: "dev.djconnect.ios", app_bundle_id: "dev.djconnect.ios",
			app_version: "example", locale: "nl-NL", categories_json: JSON.stringify([CATEGORY]), disabled: 0, invalid: 0,
			created_at: "example", updated_at: "example", last_success_at: null, last_error_code: null,
			moment_opt_in_id:"3".repeat(32),moment_opt_in_at_ms:NOW-1000 };
		await env.DB.prepare("INSERT INTO registrations VALUES(?,?,?,?,?,?,?,0,0,NULL,?,?,?,?,?,?,?,NULL)")
			.bind(registration.id, registration.apns_token_hash, registration.ha_install_id, registration.ha_user_hash,
				registration.device_id, registration.topic, registration.apns_environment, registration.client_type,
				registration.app_bundle_id, registration.categories_json, registration.apns_token_ciphertext, registration.apns_token_nonce,
				registration.moment_opt_in_id,registration.moment_opt_in_at_ms).run();
	});

	it.each([false, true])("requires a fresh original Core signature at provider entry, replay=%s", async replay => {
		let providerEntries = 0;
		const { ports } = setup({ async send(_r, _p, ctx) {
			await ctx.beforeFetch();
			providerEntries++;
			return { status: 200 };
		} });
		const original = publish();
		const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]) as CryptoKeyPair;
		const originalHash = await sha256Hex(canonical(original));
		let lastSignature: Uint8Array<ArrayBuffer> | undefined;
		const challenges: string[] = [];
		const handler = createVerifiedMomentHandler({
			...ports, admitRecipient: ports.admit,
			async resolveProducer() {
				return { installation: original.ha_install_id, audience: "test-moments", publicKey: keyPair.publicKey,
					assertCurrent() {},
					async signCurrentPublication(_event, challenge, action, deadline) {
						challenges.push(challenge);
						if (replay && lastSignature) return lastSignature;
						lastSignature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" },
							keyPair.privateKey, momentProducerTranscript("test-moments", originalHash, challenge, action, deadline)));
						return lastSignature;
					},
				};
			},
		}, "ios");
		const response = await handler(new Request("https://test.invalid/moment", { method: "POST",
			headers: { "content-type": "application/json" }, body: JSON.stringify(original) }), "send");
		expect((await response.json<{ state: string }>()).state).toBe(replay ? "unknown" : "provider_accepted");
		expect(new Set(challenges).size).toBe(2);
		expect(providerEntries).toBe(replay ? 0 : 1);
	});

	it.each(["sandbox","production"] as const)("refuses a legacy Watch category as consent in %s",async realm=>{
		await selectAppRegistration("watchos","dev.djconnect.ios.watch",realm);
		const {service,send}=setup({},"watchos");
		await expect(service.dispatch(publish(),signal())).rejects.toThrow("moment_opt_out");
		expect(send).not.toHaveBeenCalled();
		expect((await env.DB.prepare("SELECT * FROM watch_moment_operations").all()).results).toHaveLength(0);
	});

	it("keeps the app Moment ingress closed without its separate authority binding", async () => {
		const original = publish();
		const credential = await issueInstallToken(env.DB, { ha_install_id: original.ha_install_id });
		const { MOMENT_CORE_AUTHORITY: _, ...withoutAuthority } = env;
		const response = await dispatchAppMoment(new Request("https://test.invalid/v1/push/moments/ios", {
			method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + credential.token },
			body: JSON.stringify(original),
		}), withoutAuthority, () => now);
		expect(response?.status).toBe(503);
		expect((await env.DB.prepare("SELECT * FROM watch_moment_operations").all()).results).toHaveLength(0);
	});

	it.each([
		{ revoked: false, redirected: false },
		{ revoked: true, redirected: false },
		{ revoked: false, redirected: true },
	])("sends only a signed callback to the database-enrolled Core origin ($revoked, $redirected)", async ({ revoked, redirected }) => {
		const original = publish();
		const credential = await issueInstallToken(env.DB, { ha_install_id: original.ha_install_id });
		const callbackKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
		const coreKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
		const spki = base64Url(await crypto.subtle.exportKey("spki", coreKey.publicKey) as ArrayBuffer);
		await env.DB.prepare("INSERT INTO app_moment_producers VALUES(?,?,?,?,?,?,?,?,0)")
			.bind(original.ha_install_id, credential.id, "test-moments", 1, NOW + 12000, spki,
				"https://core.test.invalid", "callback-key-a").run();
		const signer = createMomentCallbackSigner({ MOMENT_CALLBACK_SIGNING_ASSIGNMENTS: JSON.stringify([{
			key_id: "callback-key-a", origin: "https://core.test.invalid", installation: original.ha_install_id,
			generation: 1, expires_at_ms: NOW + 12000,
			private_key_pkcs8: base64Url(await crypto.subtle.exportKey("pkcs8", callbackKey.privateKey) as ArrayBuffer),
		}]) }, () => NOW);
		const bodyHash = await sha256Hex(canonical(original));
		const fetcher = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
			expect(url).toBe("https://core.test.invalid/api/djconnect/v1/push/moments/proof");
			expect(init?.redirect).toBe("manual");
			expect(new Headers(init?.headers).has("Authorization")).toBe(false);
			const rawSignature = new Headers(init?.headers).get("X-DJConnect-Moment-Callback")!;
			const signature = Uint8Array.from(atob(rawSignature.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
			const signed = new Uint8Array(new TextEncoder().encode("DJC-APP-MOMENT-CALLBACK-V1\0" + init?.body));
			expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, callbackKey.publicKey, signature, signed)).toBe(true);
			const body = JSON.parse(String(init?.body));
			expect(body).toEqual({ event: original, generation: 1, action: "send", challenge: "c".repeat(43), deadline_ms: NOW + 3000 });
			if (redirected) return Response.redirect("https://different.test.invalid", 307);
			const proof = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, coreKey.privateKey,
				momentProducerTranscript("test-moments", bodyHash, body.challenge, body.action, body.deadline_ms));
			return Response.json({ signature: base64Url(proof) });
		});
		const authority = createMomentCoreAuthority({
			DB: env.DB,
			MOMENT_CALLBACK_SIGNER: {
				async signMomentCallback(keyID, origin, transcript) {
					expect([keyID, origin]).toEqual(["callback-key-a", "https://core.test.invalid"]);
					if (revoked) await env.DB.prepare("UPDATE app_moment_producers SET withdrawn=1").run();
					await expect(signer(keyID, "https://different.test.invalid", transcript)).rejects.toThrow("moment_signer");
					return signer(keyID, origin, transcript);
				},
			},
		}, () => NOW, fetcher);
		const enrollment = (await authority.resolveMomentProducer(original.ha_install_id, credential.id))!;
		const work = authority.signMomentPublication(enrollment, original, "c".repeat(43), "send", NOW + 3000);
		if (revoked || redirected) await expect(work).rejects.toThrow("moment_producer");
		else expect(await work).toHaveLength(64);
		expect(fetcher).toHaveBeenCalledTimes(revoked ? 0 : 1);
	});

	it("sends a generic exact-target alert and never treats provider acceptance as device delivery", async () => {
		const { service, send } = setup(), e = publish();
		const r = await service.dispatch(e, signal());
		expect(r).toMatchObject({ state: "provider_accepted", provider_status: 200, expires_at_ms: e.expires_at_ms });
		expect(send).toHaveBeenCalledOnce();
		const body = send.mock.calls[0]![1];
		const expected = proposal.shared_synthetic_fixture.expected_notification;
		expect(body).toMatchObject({ aps: { alert: { title: expected.title, body: expected.body } },
			open_target: expected.open_target, session_id: expected.session_id, moment_id: expected.moment_id });
		expect(body).toEqual(proposal.shared_synthetic_fixture.expected_apns.body);
		for (const privateField of ["ha_install_id", "ha_user_hash", "device_id", "token", "text", "audio", "artwork", "url"]) expect(body).not.toHaveProperty(privateField);
		expect(r).not.toHaveProperty("delivered");
	});
	it("uses the bound Moment type in the exact-target APNs alert", async () => {
		const { service, send } = setup();
		const e = publish({ locale: "nl-NL", moment_title_kind: "recording_story", dj_persona: "home_dj" });
		expect((await service.dispatch(e, signal())).state).toBe("provider_accepted");
		expect(send).toHaveBeenCalledOnce();
		const payload = send.mock.calls[0]![1];
		expect(payload).toMatchObject({
			aps: { alert: { title: "DJConnect · Je thuis-dj", body: "Opnameverhaal" } },
			open_target: "dj_moment", session_id: e.session_id, moment_id: e.moment_id,
		});
		expect(payload).not.toHaveProperty("moment_title_kind");
	});
	it("keeps a native Watch locator past the challenge without extending transport", async () => {
		const e = event({ expires_at_ms: NOW + 60_000 });
		const n = await buildMomentNotification(e, "b".repeat(64), NOW + 5_000, NOW + 30_000);
		expect(n.payload.transport_expires_at_ms).toBe(NOW + 5_000);
		expect(n.headers["apns-expiration"]).toBe(String((NOW + 5_000) / 1000));
		expect(n.payload.locator_expires_at_ms).toBe(NOW + 30_000);
		for (const bad of [NOW + 4_999, NOW + 60_001, NOW + 30_000.1]) {
			await expect(buildMomentNotification(e, "b".repeat(64), NOW + 5_000, bad)).rejects.toThrow();
		}
	});
	it("puts the Festival DJ name above the music announcement", async () => {
		const notification = await buildMomentNotification(decodeEvent(event({
			locale: "nl-NL", dj_persona: "festival_dj", moment_title_kind: "music_announcement",
		})), "recipient", NOW + 1000);
		expect(notification.payload.aps.alert).toEqual({
			title: "DJConnect · Je festival-dj", body: "Muziek aankondiging",
		});
	});
	it.each(["en", "nl", "de", "fr", "es"])("uses a generic original locale (%s)", async locale => {
		const n = await buildMomentNotification(event({ locale }), "b".repeat(64), NOW + 60_000);
		expect(n.payload.aps.alert.body.length).toBeGreaterThan(10);
		expect(JSON.stringify(n.payload)).not.toContain("example-watch");
	});
	it.each([
		["recording_story", "Opnameverhaal"], ["work_composers", "De componisten"],
		["artist_story", "Artiestenverhaal"], ["album_story", "Albumverhaal"],
		["genre_context", "Genrecontext"], ["music_announcement", "Muziek aankondiging"],
		["dj_contribution", "DJ-bijdrage"],
	] as const)("uses the Dutch catalogue description for %s", async (moment_title_kind, description) => {
		const n = await buildMomentNotification(decodeEvent(event({ locale: "nl-NL", moment_title_kind })),
			"b".repeat(64), NOW + 60_000);
		expect(n.payload.aps.alert.title).toBe("DJConnect · Je DJ");
		expect(n.payload.aps.alert.body).toBe(description);
		expect(n.payload).not.toHaveProperty("moment_title_kind");
		expect(n.payload.open_target).toBe("dj_moment");
	});
	it.each([
		["en-GB", "Music announcement"], ["de-DE", "Musikankündigung"],
		["fr-FR", "Annonce musicale"], ["es-ES", "Anuncio musical"], ["xx", "Music announcement"],
	])("localizes an announcement for %s", async (locale, title) => {
		const n = await buildMomentNotification(event({ locale, moment_title_kind: "music_announcement" }),
			"b".repeat(64), NOW + 60_000);
		expect(n.payload.aps.alert.body).toBe(title);
	});
	it.each([
	["nl-NL", "home_dj", "Je thuis-dj"],
	["nl-NL", "radio_dj", "Je radio-dj"],
	["nl-NL", "club_dj", "Je club-dj"],
	["nl-NL", "festival_dj", "Je festival-dj"],
	["en", "home_dj", "Your Home DJ"],
	["de", "home_dj", "Dein DJ zu Hause"],
	["fr", "home_dj", "Votre DJ à la maison"],
	["es", "home_dj", "Tu DJ en casa"],
] as const)("uses the DJ name in %s for %s", async (locale, dj_persona, body) => {
	const n = await buildMomentNotification(decodeEvent(event({ locale, dj_persona })),
		"recipient", NOW + 1000);
	expect(n.payload.aps.alert.title).toBe(`DJConnect · ${body}`);
	expect(n.payload).not.toHaveProperty("dj_persona");
});

it("rejects arbitrary title content and unknown fields beside the kind", () => {
	expect(() => decodeEvent({ ...event(), dj_persona: "Free text" })).toThrow(MomentError);
		expect(() => decodeEvent({ ...event(), moment_title_kind: "Free text" })).toThrow(MomentError);
		expect(() => decodeEvent({ ...event({ moment_title_kind: "artist_story" }), title: "Free text" })).toThrow(MomentError);
	});
	it("groups a Session but only collapses retries of the same event", async () => {
		const a = await buildMomentNotification(event(), "b".repeat(64), NOW + 60_000);
		const same = await buildMomentNotification(event(), "b".repeat(64), NOW + 60_000);
		const next = await buildMomentNotification(event({ event_id: "example-publication-2", moment_id: "example-moment-2" }), "b".repeat(64), NOW + 60_000);
		expect(a.headers["apns-collapse-id"]).toBe(same.headers["apns-collapse-id"]);
		expect(a.headers["apns-collapse-id"]).not.toBe(next.headers["apns-collapse-id"]);
		expect(a.payload.aps["thread-id"]).toBe(next.payload.aps["thread-id"]);
	});
	it("dedupes concurrent producers and reconstruction over actual durable rows", async () => {
		const first = setup(), e = publish();
		await Promise.all([first.service.dispatch(e, signal()), first.service.dispatch(e, signal()), first.service.dispatch(e, signal())]);
		expect(first.send).toHaveBeenCalledOnce();
		const second = setup(); expect((await second.service.dispatch(e, signal())).state).toBe("provider_accepted");
		expect(second.send).not.toHaveBeenCalled();
	});
	it.each(["session_id", "moment_id", "locale", "expires_at_ms"] as const)("refuses changing %s under an original publication ID", async field => {
		const { service, send } = setup(), e = publish(); await service.dispatch(e, signal());
		const changed = { ...e, [field]: field === "expires_at_ms" ? NOW + 65_000 : field === "locale" ? "fr" : "example-changed" } as MomentEvent;
		publications.set(changed.event_id, canonical(changed));
		await expect(service.dispatch(changed, signal())).rejects.toThrow("moment_conflict"); expect(send).toHaveBeenCalledOnce();
	});
	it("rejects a fresh event ID for the same original Moment and reusing an ID for another Moment", async () => {
		const { service, send } = setup(), original = publish(); await service.dispatch(original, signal());
		const renamed = publish({ event_id: "renamed-event", moment_id: original.moment_id });
		await expect(service.dispatch(renamed, signal())).rejects.toThrow("moment_conflict");
		const rebound = publish({ moment_id: "different-original-moment" });
		await expect(service.dispatch(rebound, signal())).rejects.toThrow("moment_conflict"); expect(send).toHaveBeenCalledOnce();
	});
	it.each(["ha_install_id", "ha_user_hash", "device_id", "topic", "app_bundle_id", "client_type", "apns_environment"])("rejects wrong recipient %s", async field => {
		const { service, send } = setup(), e = publish();
		(registration as unknown as Record<string, unknown>)[field] = field === "ha_user_hash" ? "f".repeat(64) : "example-wrong";
		await expect(service.dispatch(e, signal())).rejects.toThrow("moment_recipient"); expect(send).not.toHaveBeenCalled();
	});
	it.each(["disabled", "invalid", "opt-out"])("stops new sends after %s", async field => {
		const { service, send } = setup(), e = publish();
		if (field === "opt-out") registration.categories_json = "[]"; else (registration as unknown as Record<string, unknown>)[field] = 1;
		await expect(service.dispatch(e, signal())).rejects.toThrow("moment_opt_out"); expect(send).not.toHaveBeenCalled();
	});
	it("does not replay publications from before opt-in/pairing", async () => {
		const { service, send } = setup(), e = publish(); eligibleSince = NOW + 1;
		await expect(service.dispatch(e, signal())).rejects.toThrow("moment_historical"); expect(send).not.toHaveBeenCalled();
	});
	it("rejects expired and future publication clocks", async () => {
		const { service, send } = setup();
		now = NOW + 60_001; await expect(service.dispatch(publish(), signal())).rejects.toThrow("moment_expired");
		now = NOW; await expect(service.dispatch(publish({ created_at_ms: NOW + 10_000 }), signal())).rejects.toThrow("moment_future");
		expect(send).not.toHaveBeenCalled();
	});
	it("checks original authority and does not allow async final guards", async () => {
		const e = publish(); allowed = false;
		await expect(setup().service.dispatch(e, signal())).rejects.toThrow("synthetic currentness revoked");
		const bad = setup({ assertCurrent: (() => Promise.resolve()) as unknown as MomentPorts["assertCurrent"] });
		await expect(bad.service.dispatch(e, signal())).rejects.toThrow("moment_authority"); expect(bad.send).not.toHaveBeenCalled();
	});
	it("rejects a supplier receipt for a different original publication", async () => {
		const base = setup(), e = publish();
		const { service, send } = setup({ admit: async (v, a, s) => ({ ...await base.ports.admit(v, a, s), event_hash: "f".repeat(64) }) });
		await expect(service.dispatch(e, signal())).rejects.toThrow("moment_authority"); expect(send).not.toHaveBeenCalled();
	});
	it("rejects a backwards local clock without reaching provider effects", async () => {
		let reads = 0;
		const { service, send } = setup({ now: () => ++reads === 1 ? NOW : NOW - 1 });
		await expect(service.dispatch(publish(), signal())).rejects.toThrow("moment_clock"); expect(send).not.toHaveBeenCalled();
	});
	it("rechecks currentness immediately at the sender after async preparation", async () => {
		let effects = 0;
		const { service } = setup({ send: async (_r, _p, ctx) => { allowed = false; await ctx.beforeFetch(); effects++; return { status: 200 }; } });
		expect((await service.dispatch(publish(), signal())).state).toBe("unknown"); expect(effects).toBe(0);
	});
	it.each(["opt-out", "new-token", "other-owner"])("checks actual shared registry state at provider handoff after %s", async change => {
		let effects = 0;
		const { service } = setup({ send: async (_r, _p, ctx) => {
			const columns = { "opt-out": ["categories_json", "[]"], "new-token": ["apns_token_hash", "f".repeat(64)], "other-owner": ["ha_user_hash", "f".repeat(64)] };
			const [column, value] = columns[change as keyof typeof columns];
			await env.DB.prepare(`UPDATE registrations SET ${column}=? WHERE id=?`).bind(value, registration.id).run();
			await ctx.beforeFetch(); effects++; return { status: 200 };
		} });
		expect((await service.dispatch(publish(), signal())).state).toBe("unknown"); expect(effects).toBe(0);
	});
	it.each(["opt-out", "new-token"] as const)("blocks APNs when %s happens as the final operation read starts", async change => {
		let atProviderHandoff = false;
		let revocations = 0;
		const fetcher = vi.fn(async () => ({ status: 200 }));
		const db = new Proxy(env.DB, {
			get(target, property, receiver) {
				if (property !== "prepare") return Reflect.get(target, property, receiver);
				return (sql: string) => {
					const statement = target.prepare(sql);
					if (!atProviderHandoff || !sql.includes("FROM watch_moment_operations")) return statement;
					return {
						bind(...values: unknown[]) {
							const bound = statement.bind(...values);
							return { async first() {
								revocations++;
								if (change === "opt-out") {
									await target.prepare("UPDATE registrations SET categories_json='[]' WHERE id=?").bind(registration.id).run();
								} else {
									await target.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind("f".repeat(64), registration.id).run();
								}
								return bound.first();
							} };
						},
					};
				};
			},
		});
		const { service } = setup({ db, send: async (_r, _p, context) => {
			atProviderHandoff = true;
			try {
				await context.beforeFetch();
				return await fetcher();
			} finally {
				atProviderHandoff = false;
			}
		} });
		const result = await service.dispatch(publish(), signal());
		expect(revocations).toBe(1);
		expect(fetcher).not.toHaveBeenCalled();
		expect(result.state).toBe("unknown");
	});
	it("does not admit an encrypted token substituted by the authority adapter", async () => {
		registration.apns_token_ciphertext = "example-substituted-ciphertext";
		const { service, send } = setup(); await expect(service.dispatch(publish(), signal())).rejects.toThrow("moment_registration_changed"); expect(send).not.toHaveBeenCalled();
	});
	it("makes timeouts/unknown outcomes terminal for resend", async () => {
		const sender = vi.fn(async () => { throw Error("synthetic provider timeout"); });
		const { service } = setup({ send: sender }), e = publish();
		expect((await service.dispatch(e, signal())).state).toBe("unknown");
		expect((await service.dispatch(e, signal())).state).toBe("unknown"); expect(sender).toHaveBeenCalledOnce();
	});
	it.each([429, 500, 503])( "uses the same original event and deadline for bounded known-rejection retries (%s)", async status => {
		const sender = vi.fn<Sender>(async (_r, _p, ctx) => { await ctx.beforeFetch(); return { status, retryAfterMs: 1500 }; });
		const { service } = setup({ send: sender }), e = publish();
		const one = await service.dispatch(e, signal()); expect(one.state).toBe("retryable");
		await service.dispatch(e, signal()); expect(sender).toHaveBeenCalledTimes(1);
		now += 1500; const two = await service.dispatch(e, signal()); expect(two.state).toBe("retryable");
		now += 2000; const three = await service.dispatch(e, signal()); expect(three.state).toBe("provider_rejected");
		await service.dispatch(e, signal()); expect(sender).toHaveBeenCalledTimes(3);
		for (const call of sender.mock.calls) expect(call[2].expiresAt).toBe(e.expires_at_ms);
	});
	it("does not extend the first admitted deadline when a later supplier lease is longer", async () => {
		const sender = vi.fn<Sender>(async (_r, _p, ctx) => { await ctx.beforeFetch(); return { status: 503 }; });
		const { service } = setup({ send: sender }), e = publish(); admittedUntil = NOW + 3000;
		await service.dispatch(e, signal()); admittedUntil = NOW + 50_000; now += 3001;
		expect((await service.dispatch(e, signal())).state).toBe("expired"); expect(sender).toHaveBeenCalledOnce();
	});
	it("does not retry earlier than a provider delay beyond the original lifetime", async () => {
		const sender = vi.fn(async () => ({ status: 429, retryAfterMs: 120_000 }));
		const { service } = setup({ send: sender }), e = publish();
		expect((await service.dispatch(e, signal())).state).toBe("provider_rejected");
		now += 59_000; await service.dispatch(e, signal()); expect(sender).toHaveBeenCalledOnce();
	});
	it("does not rebind an operation after token/registration incarnation changes", async () => {
		const { service, send } = setup(), e = publish(); await service.dispatch(e, signal()); registrationBinding = "f".repeat(64);
		await expect(service.dispatch(e, signal())).rejects.toThrow("moment_conflict"); expect(send).toHaveBeenCalledOnce();
	});
	it("does not rebind a retry to a changed recipient/Profile scope with the same native registration", async () => {
		const sender = vi.fn(async () => ({ status: 503 })), { service } = setup({ send: sender }), e = publish();
		await service.dispatch(e, signal()); recipientBinding = "f".repeat(64); now += 2000;
		await expect(service.dispatch(e, signal())).rejects.toThrow("moment_conflict"); expect(sender).toHaveBeenCalledOnce();
	});
	it("keeps pre-arrival cancellation tombstones and supports withdrawal after opt-out", async () => {
		const { service, send } = setup(), e = publish(); allowed = false; registration.disabled = 1; registration.categories_json = "[]";
		expect((await service.cancel(e, signal()))?.state).toBe("cancelled");
		allowed = true; registration.disabled = 0; registration.categories_json = JSON.stringify([CATEGORY]);
		expect((await service.dispatch(e, signal())).state).toBe("cancelled"); expect(send).not.toHaveBeenCalled();
	});
	it("withdraws a retryable event without replacing its original operation", async () => {
		const sender = vi.fn(async () => ({ status: 503 })), { service } = setup({ send: sender }), e = publish();
		await service.dispatch(e, signal()); expect((await service.cancel(e, signal()))?.state).toBe("cancelled");
		now += 5000; expect((await service.dispatch(e, signal())).state).toBe("cancelled"); expect(sender).toHaveBeenCalledOnce();
	});
	it("retains original withdrawal authority after registry ownership changes, without an active credential", async () => {
		const base = setup({ send: async () => ({ status: 503 }) }), e = publish();
		await base.service.dispatch(e, signal());
		const original = await base.ports.admit(e, "cancel", signal());
		await env.DB.prepare("UPDATE registrations SET ha_user_hash=?,disabled=1 WHERE id=?").bind("f".repeat(64), registration.id).run();
		const { service, send } = setup({ admit: async () => ({ ...original, registration: undefined }) });
		expect((await service.cancel(e, signal()))?.state).toBe("cancelled"); expect(send).not.toHaveBeenCalled();
		await expect(service.dispatch(e, signal())).rejects.toThrow("moment_recipient");
	});
	it("reserves bounded capacity for cancellation, retaining earlier outcomes", async () => {
		const { service, send } = setup({ limits: { capacity: 3, installationCapacity: 3, recipientBurst: 10 } });
		await service.dispatch(publish({ event_id: "event-1" }), signal()); await service.dispatch(publish({ event_id: "event-2" }), signal());
		const last = publish({ event_id: "event-3" }); expect((await service.dispatch(last, signal())).state).toBe("capacity");
		expect((await service.cancel(last, signal()))?.state).toBe("cancelled"); expect(send).toHaveBeenCalledTimes(2);
		expect((await env.DB.prepare("SELECT count(*) AS n FROM watch_moment_operations").first<{ n: number }>())?.n).toBe(3);
	});
	it("bounds per-recipient publication bursts without overwriting original dedupe rows", async () => {
		const { service, send } = setup({ limits: { capacity: 64, installationCapacity: 32, recipientBurst: 2 } });
		await service.dispatch(publish({ event_id: "event-1" }), signal()); await service.dispatch(publish({ event_id: "event-2" }), signal());
		expect((await service.dispatch(publish({ event_id: "event-3" }), signal())).state).toBe("capacity"); expect(send).toHaveBeenCalledTimes(2);
	});
	it("invalidates only the exact current failed token binding", async () => {
		const { service } = setup({ send: async () => ({ status: 410, reason: "Unregistered" }) });
		await service.dispatch(publish(), signal());
		expect((await env.DB.prepare("SELECT disabled,invalid FROM registrations WHERE id=?").bind(registration.id).first())).toMatchObject({ disabled: 1, invalid: 1 });
	});
	it("does not invalidate a replacement token due to an old provider callback", async () => {
		const { service } = setup({ send: async () => {
			await env.DB.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind("f".repeat(64), registration.id).run();
			return { status: 410, reason: "Unregistered" };
		} });
		await service.dispatch(publish(), signal());
		expect((await env.DB.prepare("SELECT disabled FROM registrations WHERE id=?").bind(registration.id).first())).toMatchObject({ disabled: 0 });
	});
	it("keeps all payload/identity/token text out of durable operation rows", async () => {
		const { service } = setup(); await service.dispatch(publish(), signal());
		const rows = JSON.stringify((await env.DB.prepare("SELECT * FROM watch_moment_operations").all()).results);
		for (const value of ["example-install", "example-watch", "example-session", "example-moment", "Je DJ", registration.apns_token_ciphertext!]) expect(rows).not.toContain(value);
	});
	async function selectAppRegistration(clientType: ClientType, topic: string, environment: "sandbox" | "production") {
		const app = clientType !== "watchos";
		Object.assign(registration, { client_type: clientType, topic, app_bundle_id: topic, apns_environment: environment,
			moment_opt_in_id: app ? "3".repeat(32) : null, moment_opt_in_at_ms: app ? NOW - 1000 : null });
		await env.DB.prepare(`UPDATE registrations SET client_type=?, topic=?, app_bundle_id=?, apns_environment=?,
			moment_opt_in_id=?, moment_opt_in_at_ms=? WHERE id=?`).bind(clientType, topic, topic, environment,
				registration.moment_opt_in_id, registration.moment_opt_in_at_ms, registration.id).run();
	}
	it.each(["exact", "withdrawn", "other-owner", "no-enrollment", "revoked-install"])(
	"checks current installation, enrolled producer and actual iOS recipient, %s", async outcome => {
		await selectAppRegistration("ios", "dev.djconnect.ios", "production");
		registration.device_id = "djconnect-ios-ABCDEF123456";
		await env.DB.prepare("UPDATE registrations SET device_id=?, moment_owner_hash=? WHERE id=?")
			.bind(registration.device_id, "c".repeat(64), registration.id).run();
		const original = publish({ device_id: registration.device_id, ha_user_hash: "c".repeat(64),
			...(outcome === "other-owner" ? { ha_user_hash: "b".repeat(64) } : {}) });
		const credential = await issueInstallToken(env.DB, { ha_install_id: original.ha_install_id });
		const producer = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
		const publicKeySPKI = new Uint8Array(await crypto.subtle.exportKey("spki", producer.publicKey) as ArrayBuffer);
		const provider = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
		const providerBytes = new Uint8Array(await crypto.subtle.exportKey("pkcs8", provider.privateKey) as ArrayBuffer);
		const pem = "-----BEGIN PRIVATE KEY-----\n" + btoa(String.fromCharCode(...providerBytes)) + "\n-----END PRIVATE KEY-----";
		const appEnv = { DB: env.DB, APNS_TEAM_ID: "TEAM123456", APNS_KEY_ID: "LEGACY0001", APNS_PRIVATE_KEY: pem,
			APNS_ENVIRONMENT: "sandbox", APNS_PRODUCTION_KEY_ID: "PROD123456", APNS_PRODUCTION_PRIVATE_KEY: pem,
			APNS_TOKEN_ENCRYPTION_KEY: key } as AppEnv;
		const fetcher = vi.fn(async () => new Response("{}", { status: 200 }));
		let proofs = 0;
		const authority: MomentAuthorityBinding = {
			async resolveMomentProducer(installation, credentialID) {
				return outcome === "no-enrollment" || credentialID !== credential.id ? null : {
					installation, credentialID, audience: "test-moments", generation: 1,
					expiresAt: NOW + 60_000, publicKeySPKI, callbackBinding: "d".repeat(64),
				};
			},
			async signMomentPublication(_enrollment, e, challenge, action, deadline) {
				if (++proofs === 2 && outcome === "withdrawn") {
					await env.DB.prepare("UPDATE registrations SET categories_json='[]', moment_opt_in_id=NULL WHERE id=?")
						.bind(registration.id).run();
				}
				if (proofs === 2 && outcome === "revoked-install") {
					await env.DB.prepare("UPDATE install_tokens SET disabled=1 WHERE id=?").bind(credential.id).run();
				}
				const transcript = momentProducerTranscript("test-moments", await sha256Hex(canonical(e)), challenge, action, deadline);
				return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, producer.privateKey, transcript));
			},
		};
		const response = await dispatchAppMoment(new Request("https://test.invalid/v1/push/moments/ios", {
			method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + credential.token },
			body: JSON.stringify(original),
		}), { ...appEnv, MOMENT_CORE_AUTHORITY: authority }, () => now, fetcher);
		expect(response?.status).toBe(outcome === "exact" ? 200 : ["withdrawn", "revoked-install"].includes(outcome) ? 202 : 403);
		expect(fetcher).toHaveBeenCalledTimes(outcome === "exact" ? 1 : 0);
	});
	it("requires recorded app opt-in and excludes Moments from before that opt-in", async () => {
		await selectAppRegistration("ios", "dev.djconnect.ios", "production");
		eligibleSince = NOW - 3000;
		const { service, send } = setup({}, "ios");
		await expect(service.dispatch(publish({ created_at_ms: NOW - 2000 }), signal())).rejects.toThrow("moment_historical");
		registration.moment_opt_in_id = null;
		await expect(service.dispatch(publish(), signal())).rejects.toThrow("moment_opt_in_missing");
		expect(send).not.toHaveBeenCalled();
	});
	it("rechecks the original publication after sender preparation", async () => {
		const base = setup();
		const original = publish();
		const admit = vi.fn(base.ports.admit);
		let effects = 0;
		const { service } = setup({ admit, send: async (_r, _p, context) => {
			publications.delete(original.event_id);
			await context.beforeFetch();
			effects++;
			return { status: 200 };
		} });
		expect((await service.dispatch(original, signal())).state).toBe("unknown");
		expect(admit).toHaveBeenCalledTimes(2);
		expect(effects).toBe(0);
	});

	it("rejects an app opt-out and re-opt-in using the same token at provider handoff", async () => {
		await selectAppRegistration("macos", "dev.djconnect.mac", "production");
		let effects = 0;
		const { service } = setup({ send: async (_r, _p, context) => {
			await env.DB.prepare("UPDATE registrations SET moment_opt_in_id=? WHERE id=?").bind("4".repeat(32), registration.id).run();
			await context.beforeFetch();
			effects++;
			return { status: 200 };
		} }, "macos");
		expect((await service.dispatch(publish(), signal())).state).toBe("unknown");
		expect(effects).toBe(0);
	});


	it("keeps a new app opt-in active when APNs rejects a handed-off request", async () => {
		await selectAppRegistration("ios", "dev.djconnect.ios", "production");
		const { service } = setup({ send: async (_r, _p, context) => {
			await context.beforeFetch();
			await env.DB.prepare("UPDATE registrations SET moment_opt_in_id=? WHERE id=?").bind("4".repeat(32), registration.id).run();
			return { status: 410, reason: "Unregistered" };
		} }, "ios");
		expect((await service.dispatch(publish(), signal())).state).toBe("provider_rejected");
		expect(await env.DB.prepare("SELECT disabled,invalid FROM registrations WHERE id=?").bind(registration.id).first())
			.toEqual({ disabled: 0, invalid: 0 });
	});

	it.each([
		["ios", "dev.djconnect.ios", "sandbox"],
		["ios", "dev.djconnect.ios", "production"],
		["macos", "dev.djconnect.mac", "sandbox"],
		["macos", "dev.djconnect.mac", "production"],
	] as const)("signs a bounded exact-target alert for %s %s %s with mock provider egress", async (clientType, topic, environment) => {
		await selectAppRegistration(clientType, topic, environment);
		const hasWrongPlatform = setup({}, "watchos");
		const e = publish();
		await expect(hasWrongPlatform.service.dispatch(e, signal())).rejects.toThrow("moment_recipient");
		expect(hasWrongPlatform.send).not.toHaveBeenCalled();
		const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
		const bytes = await crypto.subtle.exportKey("pkcs8", pair.privateKey) as ArrayBuffer;
		const privateKey = ["-----BEGIN", " PRIVATE KEY-----\n", btoa(String.fromCharCode(...new Uint8Array(bytes))), "\n-----END", " PRIVATE KEY-----"].join("");
		const fetcher = vi.fn(async (_u: RequestInfo | URL, _init?: RequestInit) => new Response("{}", { status: 200 }));
		const appEnv = { APNS_TEAM_ID: "TEAM123456", APNS_KEY_ID: "LEGACY0001", APNS_PRIVATE_KEY: privateKey,
			APNS_ENVIRONMENT: "sandbox", APNS_PRODUCTION_KEY_ID: "PROD123456", APNS_PRODUCTION_PRIVATE_KEY: privateKey,
			APNS_TOKEN_ENCRYPTION_KEY: key, DJCONNECT_SMOKE_TEST_MODE: "enabled" } as AppEnv;
		const { service } = setup({ send: existingRelaySender(appEnv, () => now, fetcher) }, clientType);
		expect((await service.dispatch(e, signal())).state).toBe("provider_accepted");
		expect(fetcher).toHaveBeenCalledOnce();
		const host = environment === "sandbox" ? "https://api.sandbox.push.apple.com" : "https://api.push.apple.com";
		expect(String(fetcher.mock.calls[0]![0])).toBe(host + "/3/device/" + "e".repeat(64));
		const init = fetcher.mock.calls[0]![1] as RequestInit, h = new Headers(init.headers);
		expect(h.get("apns-topic")).toBe(topic);
		expect(h.get("apns-push-type")).toBe("alert");
		expect(JSON.parse(String(init.body))).toEqual(proposal.shared_synthetic_fixture.expected_apns.body);
		expect(h.get("apns-priority")).toBe("10"); expect(h.get("apns-expiration")).toBe(String((NOW + 60_000) / 1000));
		expect(init.signal).toBeInstanceOf(AbortSignal); expect(init.redirect).toBe("manual");
		const token = h.get("authorization")!.slice("bearer ".length).split(".");
		const bytesOf = (v: string) => Uint8Array.from(atob(v.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
		expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pair.publicKey, bytesOf(token[2]!), new TextEncoder().encode(token.slice(0, 2).join(".")))).toBe(true);
		fetcher.mockResolvedValueOnce(Response.redirect("https://different.test.invalid", 307));
		expect((await service.dispatch(publish({ event_id: "redirected-provider" }), signal())).state).toBe("unknown");
		expect(fetcher).toHaveBeenCalledTimes(2);
		registration.apns_token_hash = "f".repeat(64);
		await env.DB.prepare("UPDATE registrations SET apns_token_hash=? WHERE id=?").bind(registration.apns_token_hash, registration.id).run();
		expect((await service.dispatch(publish({ event_id: "mismatched-token" }), signal())).state).toBe("unknown");
		expect(fetcher).toHaveBeenCalledTimes(2);
	});
	it.each(["url", "audio", "text", "token", "open_target", "external_relay"])("rejects unknown/private wire field %s", field => {
		expect(() => decodeEvent({ ...event(), [field]: "example" })).toThrow("moment_invalid");
	});
	it("rejects overlong windows, route injection and accessor fields", () => {
		expect(() => decodeEvent(event({ expires_at_ms: NOW + 300_001 }))).toThrow();
		expect(() => decodeEvent(event({ moment_id: "https://example.invalid/other-owner" }))).toThrow();
		const e = event(); Object.defineProperty(e, "moment_id", { get() { throw Error("must not invoke"); }, enumerable: true });
		expect(() => decodeEvent(e)).toThrow("moment_invalid");
	});
	it("strictly rejects duplicate JSON keys, invalid UTF-8 and oversized bodies", async () => {
		const make = (body: string | Uint8Array) => new Request("https://example.invalid/", { method: "POST", headers: { "content-type": "application/json" }, body });
		await expect(readEvent(make(JSON.stringify(event()).replace('"moment_id":"example-moment"', '"moment_id":"example-moment","moment_id":"other"')))).rejects.toThrow("moment_json");
		await expect(readEvent(make(new Uint8Array([0xff])))).rejects.toThrow("moment_json");
		await expect(readEvent(make(" ".repeat(2049)))).rejects.toThrow("moment_size");
		expect(await readEvent(make(JSON.stringify(event())))).toEqual(event());
	});
	it("rejects cancelled/closed requests without provider effects", async () => {
		const { service, send } = setup(), e = publish(); const controller = new AbortController(); controller.abort();
		await expect(service.dispatch(e, controller.signal)).rejects.toThrow("moment_cancelled");
		service.close(); await expect(service.dispatch(e, signal())).rejects.toThrow("moment_cancelled"); expect(send).not.toHaveBeenCalled();
	});
	it("bounds an in-flight authority wait even when the supplier ignores cancellation", async () => {
		let entered!: () => void; const seen = new Promise<void>(resolve => { entered = resolve; });
		const { service, send } = setup({ admit: async () => { entered(); return await new Promise<Admission>(() => {}); } });
		const controller = new AbortController(), pending = service.dispatch(publish(), controller.signal);
		await seen; controller.abort(); await expect(pending).rejects.toThrow("moment_work_cancelled"); expect(send).not.toHaveBeenCalled();
	});
	it("makes a cancelled in-flight provider operation unknown and never retries it", async () => {
		let entered!: () => void; const seen = new Promise<void>(resolve => { entered = resolve; });
		const sender = vi.fn<Sender>(async () => { entered(); return await new Promise(() => {}); });
		const { service } = setup({ send: sender }), controller = new AbortController(), e = publish();
		const pending = service.dispatch(e, controller.signal); await seen; controller.abort();
		expect((await pending).state).toBe("unknown"); expect((await service.dispatch(e, signal())).state).toBe("unknown"); expect(sender).toHaveBeenCalledOnce();
	});
	it("does not treat a rejected async final-authority guard as a valid authority", async () => {
		const { service, send } = setup({ assertCurrent: (() => Promise.reject(new Error("synthetic rejected authority"))) as unknown as MomentPorts["assertCurrent"] });
		await expect(service.dispatch(publish(), signal())).rejects.toThrow("moment_authority"); expect(send).not.toHaveBeenCalled();
	});
	it("binds HTTP authentication to original bounded bytes and returns a safe exact receipt", async () => {
		const e = publish(), raw = JSON.stringify(e, null, 2), base = setup(); let checked = 0;
		const handle = createMomentHttpHandler(async (req, value, action, bytes) => {
			expect(req.headers.get("authorization")).toBe("Bearer example-core-request");
			expect(action).toBe("send"); expect(value).toEqual(e); expect(new TextDecoder().decode(bytes)).toBe(raw); checked++; return base.ports;
		},"ios");
		const response = await handle(new Request("https://example.invalid/", { method: "POST", headers: { "content-type": "application/json", authorization: "Bearer example-core-request" }, body: raw }), "send");
		expect(response.status).toBe(200); expect(checked).toBe(1); expect(response.headers.get("cache-control")).toBe("no-store");
		expect(await response.json()).toEqual({ version: VERSION, event_id: e.event_id, state: "provider_accepted", provider_status: 200, transport_expires_at_ms: e.expires_at_ms, retry_at_ms: null });
	});
	it.each([
		["ios", "dev.djconnect.ios"],
		["macos", "dev.djconnect.mac"],
	] as const)("allows the authenticated HTTP route to select %s", async (clientType, topic) => {
		await selectAppRegistration(clientType, topic, "production");
		const { ports, send } = setup();
		const envelope = publish();
		const request = () => new Request("https://example.invalid/", { method: "POST",
			headers: { "content-type": "application/json" }, body: JSON.stringify(envelope) });
		const watchRoute = createMomentHttpHandler(async () => ports);
		expect((await watchRoute(request(), "send")).status).toBe(403);
		expect(send).not.toHaveBeenCalled();
		const appRoute = createMomentHttpHandler(async () => ports, clientType);
		const response = await appRoute(request(), "send");
		expect(response.status).toBe(200);
		expect(await response.json()).toMatchObject({ state: "provider_accepted" });
		expect(send).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ client_type: clientType, topic }),
			expect.anything(), expect.anything());
	});
	it("denies an unauthenticated HTTP sender without admitting or sending anything", async () => {
		const base = setup(), admit = vi.spyOn(base.ports, "admit");
		const handle = createMomentHttpHandler(async () => { throw new MomentError("moment_auth_required", 401); });
		const response = await handle(new Request("https://example.invalid/", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(publish()) }), "send");
		expect(response.status).toBe(401); expect(admit).not.toHaveBeenCalled(); expect(base.send).not.toHaveBeenCalled();
	});
	it("does not expose supplier errors or private data in HTTP failure receipts", async () => {
		const handle = createMomentHttpHandler(async () => { throw Error("example-private-supplier-value"); });
		const response = await handle(new Request("https://example.invalid/", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(publish()) }), "send");
		expect(response.status).toBe(503); expect(await response.json()).toEqual({ version: VERSION, error: "moment_unavailable" });
	});
	it("rejects unsupported HTTP methods and oversized frames before supplier work", async () => {
		const auth = vi.fn(async () => setup().ports), handle = createMomentHttpHandler(auth);
		expect((await handle(new Request("https://example.invalid/"), "send")).status).toBe(405);
		expect((await handle(new Request("https://example.invalid/", { method: "POST", headers: { "content-type": "application/json" }, body: " ".repeat(2049) }), "send")).status).toBe(413);
		expect(auth).not.toHaveBeenCalled();
	});
});

import { buildApnsPayload, isInvalidTokenReason, sendApns } from "../apns";
import { resolveSupportedLanguage, type SupportedLanguage } from "../messages";
import { ordinaryAskDJDecisionSQL, ordinaryAskDJLegacyFenceEnabled, type OrdinaryAskDJFlags } from "../ordinary-alerts/delivery";
import { auditEvent, findActiveRegistrations, markRegistrationError, markRegistrationSuccess } from "../repository";
import type { AppEnv, ClientType, PushEventRequest, PushFailureSummary, Registration } from "../types";

export interface PushDeliveryResult {
	matched: number;
	delivered: number;
	failed: number;
	audit: Promise<void>;
}

function allowsAskDJ(registration: { categories_json: string }, privateReply: boolean): boolean {
	try {
		const categories: unknown = JSON.parse(registration.categories_json);
		return Array.isArray(categories) && categories.includes("ask_dj") &&
			(!privateReply || categories.includes("ask_dj_private_reply_v1"));
	} catch {
		return false;
	}
}

export async function isAlertRecipientCurrent(db: D1Database, registration: Registration, credentialId: string,
	requireUnclaimedAskDJ = false): Promise<boolean> {
	const excludeOrdinary = requireUnclaimedAskDJ && (registration.client_type === "ios" || registration.client_type === "macos");
	const claimFence = excludeOrdinary ? ` AND NOT EXISTS (${ordinaryAskDJDecisionSQL})` : "";
	const row = await db.prepare(`SELECT 1 FROM registrations
		WHERE id = ? AND ha_install_id = ? AND apns_token_nonce IS ? AND categories_json = ? AND disabled = 0 AND invalid = 0
		AND EXISTS (SELECT 1 FROM install_tokens WHERE id = ? AND ha_install_id = registrations.ha_install_id AND disabled = 0)${claimFence}`)
		.bind(registration.id, registration.ha_install_id, registration.apns_token_nonce, registration.categories_json, credentialId,
			...(excludeOrdinary ? [registration.ha_install_id, registration.device_id] : [])).first();
	return row !== null;
}

const TEST_NOTIFICATION: Record<SupportedLanguage, string> = {
	en: "This is a test notification from DJConnect.",
	nl: "Dit is een testmelding van DJConnect.",
	de: "Dies ist eine Testmitteilung von DJConnect.",
	fr: "Ceci est une notification de test de DJConnect.",
	es: "Esta es una notificación de prueba de DJConnect.",
};

export async function deliverDeviceTestPush(env: AppEnv, scope: {
	ha_install_id: string; device_id: string; client_type: ClientType; registration_id: string;
}, credentialId: string): Promise<"accepted" | "recipient_unavailable" | "provider_failed" | "delivery_unknown"> {
	const registration = await env.DB.prepare(`SELECT * FROM registrations
		WHERE id = ? AND ha_install_id = ? AND device_id = ? AND client_type = ? AND disabled = 0 AND invalid = 0
		AND EXISTS (SELECT 1 FROM json_each(categories_json) WHERE value = 'test_push_v1')`)
		.bind(scope.registration_id, scope.ha_install_id, scope.device_id, scope.client_type).first<Registration>();
	if (!registration) return "recipient_unavailable";
	const recipientChanged = new Error("test_recipient_changed");
	try {
		const delivery = await sendApns(env, registration, {
			aps: {
				alert: { title: "DJConnect", body: TEST_NOTIFICATION[resolveSupportedLanguage(registration.locale)] },
				sound: "default",
				"thread-id": "djconnect-test",
			},
			event_type: "test_push",
		}, async (endpoint, options) => {
			if (!await isAlertRecipientCurrent(env.DB, registration, credentialId)) throw recipientChanged;
			const headers = new Headers(options?.headers);
			headers.set("apns-expiration", "0");
			return fetch(endpoint, { ...options, headers });
		});
		return delivery.ok ? "accepted" : "provider_failed";
	} catch (error) {
		return error === recipientChanged ? "recipient_unavailable" : "delivery_unknown";
	}
}

export async function deliverPushEvent(env: AppEnv & OrdinaryAskDJFlags, input: PushEventRequest, credentialId: string, deviceID?: string): Promise<PushDeliveryResult> {
	// A legacy unaddressed Ask reply cannot identify the device that asked.
	// Keep this restriction during rollback even when signed delivery is off.
	const ordinaryAskDJ = (input.event_type === "ask_dj_response" || input.event_type === "ask_dj_confirm") &&
		ordinaryAskDJLegacyFenceEnabled(env);
	const scoped = ordinaryAskDJ && deviceID === undefined ? [] : await findActiveRegistrations(env.DB, input);
	const matched = deviceID === undefined ? scoped : scoped.filter(row => row.device_id === deviceID);
	// Token rotation must leave a single current registration for targeted delivery.
	const registrations = deviceID !== undefined && matched.length !== 1 ? [] : matched;
	let delivered = 0;
	let failed = 0;
	const failures = new Map<string, PushFailureSummary>();
	const registrationChanged = new Error("registration_changed");

	for (const registration of registrations) {
		if (!allowsAskDJ(registration, input.private_reply_expires_at !== undefined)) continue;
		const payload = buildApnsPayload({ ...input, locale: registration.locale });
		const result = await sendApns(env, registration, payload, async (endpoint, options) => {
			if (!await isAlertRecipientCurrent(env.DB, registration, credentialId, ordinaryAskDJ)) throw registrationChanged;
			const expiry = input.private_reply_expires_at;
			if (expiry === undefined) return fetch(endpoint, options);
			if (expiry <= Math.floor(Date.now() / 1000)) throw registrationChanged;
			const headers = new Headers(options?.headers);
			headers.set("apns-expiration", String(expiry));
			return fetch(endpoint, { ...options, headers });
		}).catch((error: unknown) => {
			if (error === registrationChanged) return null;
			throw error;
		});
		if (!result) continue;
		if (result.ok) {
			delivered += 1;
			await markRegistrationSuccess(env.DB, registration);
		} else {
			failed += 1;
			incrementFailure(failures, registration.client_type, result.status, result.reason ?? `HTTP_${result.status}`);
			await markRegistrationError(
				env.DB,
				registration,
				result.reason ?? `HTTP_${result.status}`,
				isInvalidTokenReason(result.status, result.reason),
			);
		}
	}

	const audit = auditEvent(env.DB, {
		ha_install_id: input.ha_install_id,
		event_type: input.event_type,
		client_type: input.client_types?.length === 1 ? input.client_types[0] : undefined,
		target: delivered + failed,
		success: delivered,
		error: failed,
		failures: [...failures.values()],
	});

	return { matched: delivered + failed, delivered, failed, audit };
}

function incrementFailure(failures: Map<string, PushFailureSummary>, clientType: ClientType, status: number, reason: string): void {
	const key = `${clientType}:${status}:${reason}`;
	const existing = failures.get(key);
	if (existing) {
		existing.count += 1;
		return;
	}
	failures.set(key, { client_type: clientType, status, reason, count: 1 });
}

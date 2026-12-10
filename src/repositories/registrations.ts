import { cryptoRandomId, encryptSecret, sha256Hex } from "../crypto";
import type { ApnsEnvironment, ClientType, OrdinaryPushRegistrationStatusRequest, PushEventRequest, RegisterRequest, Registration, UnregisterRequest } from "../types";

function topicForClientType(env: { APNS_TOPIC_IOS: string; APNS_TOPIC_MACOS: string; APNS_TOPIC_WATCHOS: string }, clientType: ClientType): string {
	switch (clientType) {
		case "ios":
			return env.APNS_TOPIC_IOS;
		case "macos":
			return env.APNS_TOPIC_MACOS;
		case "watchos":
			return env.APNS_TOPIC_WATCHOS;
	}
}

const currentCredential = "EXISTS(SELECT 1 FROM install_tokens WHERE id=? AND ha_install_id=? AND disabled=0)";

export async function upsertRegistration(db: D1Database, env: { APNS_TOPIC_IOS: string; APNS_TOPIC_MACOS: string; APNS_TOPIC_WATCHOS: string; APNS_ENVIRONMENT: ApnsEnvironment; APNS_TOKEN_ENCRYPTION_KEY: string }, input: RegisterRequest, credentialId: string): Promise<{ id: string; tokenHash: string } | null> {
	const tokenHash = await sha256Hex(input.apns_token);
	const encryptedToken = await encryptSecret(input.apns_token, env.APNS_TOKEN_ENCRYPTION_KEY);
	const id = cryptoRandomId();
	const apnsEnvironment = input.apns_environment ?? env.APNS_ENVIRONMENT;
	const topic = topicForClientType(env, input.client_type);
	const categories = JSON.stringify(input.categories ?? []);
	const replaces = input.replaces_revoked_registration_id ?? null;
	const receiptVersion = input.registration_receipt_version === 1 || replaces !== null ? 1 : 0;
	const scope = [input.ha_install_id, input.device_id, input.client_type];
	const pending = `SELECT registration_id FROM ordinary_push_revocations
		WHERE ha_install_id=? AND device_id=? AND client_type=? AND replaced_by IS NULL`;

	const upsert = db.prepare(`
		INSERT INTO registrations (
			id, ha_install_id, ha_user_hash, device_id, client_type, apns_token_hash,
			apns_token, apns_token_ciphertext, apns_token_nonce, apns_token_key_version,
			apns_environment, topic, app_bundle_id,
			app_version, locale, categories_json, moment_owner_hash, registration_receipt_version,
			disabled, invalid, created_at, updated_at
		)
		SELECT ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, datetime('now'), datetime('now')
		WHERE ${currentCredential} AND (
		  (? IS NULL AND NOT EXISTS (${pending}))
		  OR (? IS NOT NULL AND EXISTS (SELECT 1 FROM (${pending}) WHERE registration_id=?))
		)
		ON CONFLICT(ha_install_id, device_id, client_type, apns_token_hash) DO UPDATE SET
			id = CASE WHEN ? IS NULL THEN registrations.id ELSE excluded.id END,
			ha_user_hash = excluded.ha_user_hash,
			apns_token = excluded.apns_token,
			apns_token_ciphertext = excluded.apns_token_ciphertext,
			apns_token_nonce = excluded.apns_token_nonce,
			apns_token_key_version = excluded.apns_token_key_version,
			apns_environment = excluded.apns_environment,
			topic = excluded.topic,
			app_bundle_id = excluded.app_bundle_id,
			app_version = excluded.app_version,
			locale = excluded.locale,
			categories_json = excluded.categories_json,
			moment_owner_hash = excluded.moment_owner_hash,
			registration_receipt_version = max(registrations.registration_receipt_version, excluded.registration_receipt_version),
			disabled = 0,
			invalid = 0,
			updated_at = datetime('now'),
			last_error_code = NULL
		RETURNING id
	`).bind(
		id,
		input.ha_install_id,
		input.ha_user_hash ?? null,
		input.device_id,
		input.client_type,
		tokenHash,
		encryptedToken.ciphertext,
		encryptedToken.nonce,
		encryptedToken.keyVersion,
		apnsEnvironment,
		topic,
		input.app_bundle_id ?? null,
		input.app_version ?? null,
		input.locale ?? null,
		categories,
		input.moment_owner_hash ?? null,
		receiptVersion,
		credentialId, input.ha_install_id, replaces, ...scope, replaces, ...scope, replaces, replaces,
	);
	// The last authenticated registration to commit owns this recipient's
	// categories and token. D1 batches commit both writes atomically.
	const retirePrevious = db.prepare(`
		DELETE FROM registrations
		WHERE ha_install_id = ? AND device_id = ? AND client_type = ?
		  AND ha_user_hash IS ? AND apns_token_hash <> ?
		  AND EXISTS(SELECT 1 FROM registrations WHERE ha_install_id=? AND device_id=? AND client_type=? AND apns_token_nonce=?)
	`).bind(...scope, input.ha_user_hash ?? null, tokenHash, ...scope, encryptedToken.nonce);
	const consumeRevocation = db.prepare(`UPDATE ordinary_push_revocations SET replaced_by=?,apns_token_hash=NULL
		WHERE ha_install_id=? AND device_id=? AND client_type=? AND replaced_by IS NULL
		  AND ? IS NOT NULL AND EXISTS(SELECT 1 FROM registrations WHERE id=? AND apns_token_nonce=?)`)
		.bind(id, ...scope, replaces, id, encryptedToken.nonce);
	const [written] = await db.batch<{ id: string }>([upsert, retirePrevious, consumeRevocation]);
	const persisted = written?.results[0];
	if (persisted) return { id: persisted.id, tokenHash };
	if (!replaces) return null;

	// A lost success can be recovered without changing the new consent or token.
	const replay = await db.prepare(`
		SELECT r.id FROM ordinary_push_revocations v JOIN registrations r ON r.id=v.replaced_by
		WHERE v.registration_id=? AND v.ha_install_id=? AND v.device_id=? AND v.client_type=?
		  AND r.ha_install_id=v.ha_install_id AND r.device_id=v.device_id AND r.client_type=v.client_type
		  AND r.disabled=0 AND r.invalid=0 AND r.apns_token_hash=? AND r.apns_environment=? AND r.topic=?
		  AND r.ha_user_hash IS ? AND r.moment_owner_hash IS ? AND r.categories_json=?
		  AND r.app_bundle_id IS ? AND r.app_version IS ? AND r.locale IS ?
		  AND ${currentCredential}
	`).bind(replaces, ...scope, tokenHash, apnsEnvironment, topic, input.ha_user_hash ?? null,
		input.moment_owner_hash ?? null, categories, input.app_bundle_id ?? null, input.app_version ?? null,
		input.locale ?? null, credentialId, input.ha_install_id).first<{ id: string }>();
	return replay ? { id: replay.id, tokenHash } : null;
}

export async function matchingOrdinaryPushRevocation(db: D1Database, input: RegisterRequest, credentialId: string) {
	if (input.replaces_revoked_registration_id !== undefined) return null;

	const tokenHash = await sha256Hex(input.apns_token);
	const rows = await db.prepare(`
		SELECT registration_id, affected_categories_json FROM ordinary_push_revocations
		WHERE ha_install_id=? AND device_id=? AND client_type=? AND ha_user_hash IS ? AND apns_token_hash=?
		  AND replaced_by IS NULL AND ${currentCredential}
		LIMIT 2
	`).bind(input.ha_install_id, input.device_id, input.client_type, input.ha_user_hash ?? null,
		tokenHash, credentialId, input.ha_install_id).all<{ registration_id: string; affected_categories_json: string }>();
	const row = rows.results.length === 1 ? rows.results[0] : undefined;
	return row ? {
		id: row.registration_id,
		state: "revoked",
		affected_categories: JSON.parse(row.affected_categories_json) as string[],
	} : null;
}

export async function ordinaryPushRegistrationStatus(db: D1Database, input: OrdinaryPushRegistrationStatusRequest, credentialId: string) {
	const coordinates = [input.registration_id, input.ha_install_id, input.device_id, input.client_type];
	const row = await db.prepare(`
		SELECT 'revoked' state, affected_categories_json FROM ordinary_push_revocations
		WHERE registration_id=? AND ha_install_id=? AND device_id=? AND client_type=? AND ${currentCredential}
		UNION ALL
		SELECT 'active' state, '[]' affected_categories_json FROM registrations
		WHERE id=? AND ha_install_id=? AND device_id=? AND client_type=? AND disabled=0 AND invalid=0 AND ${currentCredential}
	`).bind(...coordinates, credentialId, input.ha_install_id, ...coordinates, credentialId, input.ha_install_id).first<{ state: "revoked" | "active"; affected_categories_json: string }>();
	return { state: row?.state ?? "unknown", affected_categories: row ? JSON.parse(row.affected_categories_json) as string[] : [] };
}

/** Unmounted local stored-row witness. A match is not current owner consent,
 * a native key, APNs evidence, or public readiness; never expose it as such.
 * Future mounted reads also require independent current Watch Ask authority
 * and must recheck that authority after this atomic database query.
 */
export async function readStoredWatchAskCandidate(
	db: D1Database, input: Omit<OrdinaryPushRegistrationStatusRequest, "client_type">,
	credentialId: string, expected: string,
) {
	const coordinates = [input.registration_id, input.ha_install_id, input.device_id, "watchos"];
	const scope = [...coordinates, expected, credentialId, input.ha_install_id, expected];
	const currentOwnerCredential = "EXISTS(SELECT 1 FROM install_tokens WHERE id=? AND ha_install_id=? AND ha_user_hash=? AND disabled=0)";
	// Ownerless installation-wide credentials cannot supply an owner-bound
	// Watch proof. An existing persisted owner is a necessary consistency
	// fence, not authority to enrol, relabel or mint that owner.
	// This is an observation of the existing Watch row, not
	// native first-key, APNs acceptance, or permission to create a recipient.
	const match = await db.prepare(`
		SELECT 'revoked' state, affected_categories_json, 0 stored_candidate FROM ordinary_push_revocations
		WHERE registration_id=? AND ha_install_id=? AND device_id=? AND client_type=? AND ha_user_hash=? AND ${currentOwnerCredential}
		UNION ALL
		SELECT 'active' state, '[]' affected_categories_json,
			(r.topic='dev.djconnect.ios.watch' AND r.app_bundle_id IS 'dev.djconnect.ios.watch'
			 AND r.apns_environment IN ('sandbox','production')
			 AND length(r.apns_token_ciphertext)>0 AND length(r.apns_token_nonce)>0
			 AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(r.categories_json)
			                  THEN CASE WHEN json_type(r.categories_json)='array' THEN r.categories_json ELSE '[]' END
			                  ELSE '[]' END)
			             WHERE value='ask_dj')
			 AND NOT EXISTS (SELECT 1 FROM registrations sibling
			                 WHERE sibling.ha_install_id=r.ha_install_id AND sibling.ha_user_hash=r.ha_user_hash
			                   AND sibling.device_id=r.device_id AND sibling.client_type=r.client_type
			                   AND sibling.id<>r.id AND sibling.disabled=0 AND sibling.invalid=0)) stored_candidate
		FROM registrations r
		WHERE r.id=? AND r.ha_install_id=? AND r.device_id=? AND r.client_type=? AND r.ha_user_hash=?
		  AND r.disabled=0 AND r.invalid=0 AND ${currentOwnerCredential}
	`).bind(...scope, ...scope).first<{ state: "revoked" | "active"; affected_categories_json: string; stored_candidate: number }>();
	return { state: match?.state ?? "unknown",
		affected_categories: match ? JSON.parse(match.affected_categories_json) as string[] : [],
		stored_candidate: match?.state === "active" && match.stored_candidate === 1 };
}

export async function unregister(db: D1Database, input: UnregisterRequest): Promise<number> {
	let statement = "DELETE FROM registrations WHERE ha_install_id = ? AND device_id = ?";
	const params: string[] = [input.ha_install_id, input.device_id];
	if (input.registration_id !== undefined) {
		statement += " AND id = ?";
		params.push(input.registration_id);
	}
	if (input.client_type) {
		statement += " AND client_type = ?";
		params.push(input.client_type);
	}
	if (input.apns_token) {
		statement += " AND apns_token_hash = ?";
		params.push(await sha256Hex(input.apns_token));
	}
	const result = await db.prepare(statement).bind(...params).run();
	return result.meta.changes ?? 0;
}

export async function findActiveRegistrations(db: D1Database, input: PushEventRequest): Promise<Registration[]> {
	let statement = "SELECT * FROM registrations WHERE ha_install_id = ? AND disabled = 0 AND invalid = 0";
	const params: string[] = [input.ha_install_id];
	if (input.ha_user_hash) {
		statement += " AND ha_user_hash = ?";
		params.push(input.ha_user_hash);
	}
	if (input.client_types?.length) {
		statement += ` AND client_type IN (${input.client_types.map(() => "?").join(", ")})`;
		params.push(...input.client_types);
	}
	const result = await db.prepare(statement).bind(...params).all<Registration>();
	return result.results ?? [];
}

export async function isRegistrationCurrent(db: D1Database, registration: Registration): Promise<boolean> {
	const row = await db.prepare(`SELECT 1 FROM registrations
		WHERE id = ? AND apns_token_nonce IS ? AND disabled = 0 AND invalid = 0`)
		.bind(registration.id, registration.apns_token_nonce).first();
	return row !== null;
}

export async function markRegistrationSuccess(db: D1Database, registration: Registration): Promise<void> {
	await db.prepare(`UPDATE registrations SET last_success_at = datetime('now'), last_error_code = NULL, updated_at = datetime('now')
		WHERE id = ? AND apns_token_nonce IS ? AND disabled = 0 AND invalid = 0`)
		.bind(registration.id, registration.apns_token_nonce).run();
}

export async function markRegistrationError(db: D1Database, registration: Registration, code: string, disable: boolean): Promise<void> {
	if (disable) {
		const coordinates = [registration.id, registration.apns_token_nonce];
		await db.batch([
			db.prepare(`UPDATE registrations SET invalid=1,disabled=1,last_error_code='InvalidOrdinaryPushToken'
				WHERE id=? AND apns_token_nonce IS ? AND disabled=0 AND invalid=0`).bind(...coordinates),
			db.prepare("DELETE FROM registrations WHERE id=? AND apns_token_nonce IS ? AND invalid=1").bind(...coordinates),
		]);
		return;
	}
	await db.prepare(`
		UPDATE registrations SET last_error_code = ?, updated_at = datetime('now')
		WHERE id = ? AND apns_token_nonce IS ? AND disabled = 0 AND invalid = 0
	`).bind(code, registration.id, registration.apns_token_nonce).run();
}

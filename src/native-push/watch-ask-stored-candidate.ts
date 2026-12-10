import type { OrdinaryPushRegistrationStatusRequest } from "../types";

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

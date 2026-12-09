-- Default dark: no existing registration gets marked. The companion marker and
-- one-use permit are private server state; no request chooses a marker or permit.
CREATE TABLE protected_watch_registrations (
  installation TEXT NOT NULL, device TEXT NOT NULL, scope TEXT NOT NULL,
  registration TEXT, nonce TEXT, token_hash TEXT,
  pending_invalidation INTEGER NOT NULL DEFAULT 0 CHECK(pending_invalidation IN (0,1)),
  PRIMARY KEY (installation,device), UNIQUE (registration),
  CHECK ((registration IS NULL AND nonce IS NULL AND token_hash IS NULL) OR
         (registration IS NOT NULL AND nonce IS NOT NULL AND token_hash IS NOT NULL))
);
CREATE TABLE protected_watch_registration_permits (
  registration TEXT PRIMARY KEY NOT NULL, nonce TEXT NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('rotate','delete')),
  new_registration TEXT, new_nonce TEXT, new_hash TEXT,
  CHECK ((action='delete' AND new_registration IS NULL AND new_nonce IS NULL AND new_hash IS NULL) OR
         (action='rotate' AND new_registration IS NOT NULL AND new_nonce IS NOT NULL AND new_hash IS NOT NULL))
);
-- A second ordinary registration at this same protected Watch receiver must not
-- rehome the sender, or evade it by creating a new row instead of an UPSERT.
CREATE TRIGGER protected_watch_registration_no_generic_insert
BEFORE INSERT ON registrations
WHEN EXISTS (SELECT 1 FROM protected_watch_registrations m WHERE m.registration=NEW.id OR
  (NEW.client_type='watchos' AND m.installation=NEW.ha_install_id AND m.device=NEW.device_id))
BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER protected_watch_registration_no_generic_rehome
BEFORE UPDATE ON registrations
WHEN (NEW.client_type IS NOT OLD.client_type OR NEW.ha_install_id IS NOT OLD.ha_install_id OR NEW.device_id IS NOT OLD.device_id)
AND EXISTS (SELECT 1 FROM protected_watch_registrations m WHERE NEW.client_type='watchos' AND
  m.installation=NEW.ha_install_id AND m.device=NEW.device_id)
BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER protected_watch_registration_no_generic_update
BEFORE UPDATE ON registrations
WHEN EXISTS (SELECT 1 FROM protected_watch_registrations m WHERE m.registration=OLD.id AND m.nonce IS OLD.apns_token_nonce)
AND (
  NEW.id IS NOT OLD.id OR NEW.client_type IS NOT OLD.client_type OR NEW.ha_install_id IS NOT OLD.ha_install_id
  OR NEW.ha_user_hash IS NOT OLD.ha_user_hash OR NEW.device_id IS NOT OLD.device_id OR NEW.topic IS NOT OLD.topic
  OR NEW.apns_environment IS NOT OLD.apns_environment OR NEW.app_bundle_id IS NOT OLD.app_bundle_id
  OR NEW.apns_token IS NOT OLD.apns_token OR NEW.apns_token_hash IS NOT OLD.apns_token_hash
  OR NEW.apns_token_ciphertext IS NOT OLD.apns_token_ciphertext OR NEW.apns_token_nonce IS NOT OLD.apns_token_nonce
  OR NEW.apns_token_key_version IS NOT OLD.apns_token_key_version
  OR NEW.categories_json IS NOT OLD.categories_json OR NEW.moment_owner_hash IS NOT OLD.moment_owner_hash
  OR NEW.moment_opt_in_id IS NOT OLD.moment_opt_in_id OR NEW.moment_opt_in_at_ms IS NOT OLD.moment_opt_in_at_ms
  OR NEW.disabled IS NOT OLD.disabled OR NEW.invalid IS NOT OLD.invalid
)
AND NOT EXISTS (
  SELECT 1 FROM protected_watch_registration_permits p WHERE p.registration=OLD.id AND p.nonce IS OLD.apns_token_nonce
    AND p.action='rotate' AND p.new_registration=NEW.id AND p.new_nonce IS NEW.apns_token_nonce AND p.new_hash=NEW.apns_token_hash
    AND NEW.client_type IS OLD.client_type AND NEW.ha_install_id IS OLD.ha_install_id AND NEW.ha_user_hash IS OLD.ha_user_hash
    AND NEW.device_id IS OLD.device_id AND NEW.topic IS OLD.topic AND NEW.apns_environment IS OLD.apns_environment
    AND NEW.app_bundle_id IS OLD.app_bundle_id AND NEW.categories_json IS OLD.categories_json
    AND NEW.moment_owner_hash IS OLD.moment_owner_hash AND NEW.moment_opt_in_id IS OLD.moment_opt_in_id
    AND NEW.moment_opt_in_at_ms IS OLD.moment_opt_in_at_ms AND NEW.disabled IS OLD.disabled AND NEW.invalid IS OLD.invalid
)
BEGIN
  -- Report only an exact provider invalidation attempt as pending. Stale
  -- provider nonce does not match the ordinary UPDATE and cannot get here.
  UPDATE protected_watch_registrations SET pending_invalidation=1
    WHERE registration=OLD.id AND nonce IS OLD.apns_token_nonce AND OLD.invalid=0 AND NEW.invalid=1 AND NEW.disabled=1
      AND NEW.last_error_code IN ('InvalidOrdinaryPushToken','InvalidWatchToken','InvalidMomentToken');
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER protected_watch_registration_no_generic_delete
BEFORE DELETE ON registrations
WHEN EXISTS (SELECT 1 FROM protected_watch_registrations m WHERE m.registration=OLD.id AND m.nonce IS OLD.apns_token_nonce)
AND NOT EXISTS (
 SELECT 1 FROM protected_watch_registration_permits p WHERE p.registration=OLD.id AND p.nonce IS OLD.apns_token_nonce AND p.action='delete'
)
BEGIN
 SELECT RAISE(IGNORE);
END;
-- The protected row and marker move or retire atomically with the authorized
-- mutation. Even deletion keeps the scoped owner marker as a deny tombstone.
CREATE TRIGGER protected_watch_registration_move_marker
AFTER UPDATE ON registrations
WHEN NEW.id IS NOT OLD.id
BEGIN
 UPDATE protected_watch_registrations SET registration=NEW.id, nonce=NEW.apns_token_nonce,
  token_hash=NEW.apns_token_hash,pending_invalidation=0 WHERE registration=OLD.id AND nonce IS OLD.apns_token_nonce;
END;
CREATE TRIGGER protected_watch_registration_retire_marker
AFTER DELETE ON registrations
BEGIN
 UPDATE protected_watch_registrations SET registration=NULL,nonce=NULL,token_hash=NULL,pending_invalidation=0
  WHERE registration=OLD.id AND nonce IS OLD.apns_token_nonce;
END;

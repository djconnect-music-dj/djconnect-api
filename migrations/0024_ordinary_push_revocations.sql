-- Keep the scoped receipt after erasing the rejected token. The one-way digest
-- lets an older paired client recover its receipt using the same token.
CREATE TABLE ordinary_push_revocations (
  registration_id TEXT PRIMARY KEY,
  ha_install_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  client_type TEXT NOT NULL,
  ha_user_hash TEXT,
  apns_token_hash TEXT,
  affected_categories_json TEXT NOT NULL,
  replaced_by TEXT
);
CREATE INDEX ordinary_push_revocations_scope
 ON ordinary_push_revocations (ha_install_id, device_id, client_type, replaced_by);

CREATE TRIGGER ordinary_push_capture_provider_revocation
AFTER UPDATE OF invalid ON registrations
WHEN OLD.invalid = 0 AND OLD.disabled = 0 AND NEW.invalid = 1
 AND NEW.last_error_code IN ('InvalidOrdinaryPushToken', 'InvalidMomentToken', 'InvalidWatchToken')
BEGIN
  INSERT INTO ordinary_push_revocations
    (registration_id, ha_install_id, device_id, client_type, ha_user_hash, apns_token_hash, affected_categories_json)
  SELECT OLD.id, OLD.ha_install_id, OLD.device_id, OLD.client_type, OLD.ha_user_hash, OLD.apns_token_hash,
    json_group_array(category)
  FROM (
    SELECT DISTINCT value AS category
    FROM json_each(CASE WHEN json_valid(OLD.categories_json) THEN OLD.categories_json ELSE '[]' END)
    WHERE value = 'ask_dj' OR (OLD.client_type <> 'watchos' AND value = 'dj_moments_v1')
    ORDER BY value
  )
  HAVING count(*) > 0
  ON CONFLICT (registration_id) DO NOTHING;
END;

-- Only clients that support receipt recovery can safely require fresh opt-in.
-- Existing rows and earlier Core clients retain their normal token rotation.
ALTER TABLE registrations ADD COLUMN registration_receipt_version INTEGER NOT NULL DEFAULT 0
  CHECK (registration_receipt_version IN (0, 1));

DROP TRIGGER ordinary_push_capture_provider_revocation;

CREATE TRIGGER ordinary_push_capture_provider_revocation
AFTER UPDATE OF invalid ON registrations
WHEN OLD.registration_receipt_version = 1 AND OLD.invalid = 0 AND OLD.disabled = 0 AND NEW.invalid = 1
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

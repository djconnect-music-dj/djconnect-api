-- Existing rows have no verified opt-in time or incarnation to backfill.
ALTER TABLE registrations ADD COLUMN moment_opt_in_id TEXT;
ALTER TABLE registrations ADD COLUMN moment_opt_in_at_ms INTEGER
  CHECK (moment_opt_in_at_ms IS NULL OR moment_opt_in_at_ms > 0);

-- Watch uses its separate signed preference owner.
CREATE TRIGGER registrations_record_app_moment_opt_in
AFTER INSERT ON registrations
WHEN NEW.client_type IN ('ios', 'macos')
 AND NEW.disabled = 0 AND NEW.invalid = 0
 AND length(NEW.ha_user_hash) = 64 AND NEW.ha_user_hash NOT GLOB '*[^0-9a-f]*'
 AND CASE WHEN json_valid(NEW.categories_json) AND substr(NEW.categories_json, 1, 1) = '['
   THEN EXISTS (SELECT 1 FROM json_each(NEW.categories_json) WHERE value = 'dj_moments_v1')
   ELSE 0 END
BEGIN
  UPDATE registrations SET moment_opt_in_id = lower(hex(randomblob(16))),
   moment_opt_in_at_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
   WHERE id = NEW.id;
END;

CREATE TRIGGER registrations_refresh_app_moment_opt_in
AFTER UPDATE OF categories_json, ha_install_id, ha_user_hash, device_id, client_type,
 apns_token_hash, apns_environment, topic, app_bundle_id, disabled, invalid ON registrations
BEGIN
  UPDATE registrations SET moment_opt_in_id = NULL, moment_opt_in_at_ms = NULL
   WHERE id = NEW.id AND (
    OLD.ha_install_id IS NOT NEW.ha_install_id OR OLD.ha_user_hash IS NOT NEW.ha_user_hash
    OR OLD.device_id IS NOT NEW.device_id OR OLD.client_type IS NOT NEW.client_type
    OR OLD.apns_token_hash IS NOT NEW.apns_token_hash OR OLD.apns_environment IS NOT NEW.apns_environment
    OR OLD.topic IS NOT NEW.topic OR OLD.app_bundle_id IS NOT NEW.app_bundle_id
    OR OLD.disabled IS NOT NEW.disabled OR OLD.invalid IS NOT NEW.invalid
    OR CASE WHEN json_valid(NEW.categories_json) AND substr(NEW.categories_json, 1, 1) = '['
      THEN NOT EXISTS (SELECT 1 FROM json_each(NEW.categories_json) WHERE value = 'dj_moments_v1')
      ELSE 1 END
   );
  UPDATE registrations SET moment_opt_in_id = lower(hex(randomblob(16))),
   moment_opt_in_at_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
   WHERE id = NEW.id AND moment_opt_in_id IS NULL
    AND NEW.client_type IN ('ios', 'macos')
    AND NEW.disabled = 0 AND NEW.invalid = 0
    AND length(NEW.ha_user_hash) = 64 AND NEW.ha_user_hash NOT GLOB '*[^0-9a-f]*'
    AND CASE WHEN json_valid(NEW.categories_json) AND substr(NEW.categories_json, 1, 1) = '['
      THEN EXISTS (SELECT 1 FROM json_each(NEW.categories_json) WHERE value = 'dj_moments_v1')
      ELSE 0 END;
END;

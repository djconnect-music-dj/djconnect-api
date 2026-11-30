-- The ordinary HA account hash continues to identify Ask DJ and app relay rows.
-- An app Moment additionally requires an installed device/Profile incarnation.
ALTER TABLE registrations ADD COLUMN moment_owner_hash TEXT
  CHECK (moment_owner_hash IS NULL OR (
    length(moment_owner_hash) = 64 AND moment_owner_hash NOT GLOB '*[^0-9a-f]*'
  ));

CREATE TRIGGER registrations_change_app_moment_owner
AFTER UPDATE OF moment_owner_hash ON registrations
WHEN OLD.moment_owner_hash IS NOT NEW.moment_owner_hash
BEGIN
  UPDATE registrations SET moment_opt_in_id = NULL, moment_opt_in_at_ms = NULL WHERE id = NEW.id;
  UPDATE registrations SET moment_opt_in_id = lower(hex(randomblob(16))),
    moment_opt_in_at_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
  WHERE id = NEW.id AND NEW.moment_owner_hash IS NOT NULL AND NEW.client_type IN ('ios', 'macos')
    AND NEW.disabled = 0 AND NEW.invalid = 0
    AND CASE WHEN json_valid(NEW.categories_json) AND substr(NEW.categories_json, 1, 1) = '['
      THEN EXISTS (SELECT 1 FROM json_each(NEW.categories_json) WHERE value = 'dj_moments_v1')
      ELSE 0 END;
END;

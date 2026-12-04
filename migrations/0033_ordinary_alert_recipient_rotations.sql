-- The recipient can rotate without rewriting the existing per-channel decisions.
ALTER TABLE ordinary_alert_profile_bindings ADD COLUMN recipient_generation INTEGER NOT NULL DEFAULT 1
 CHECK(recipient_generation >= 1);

CREATE TABLE ordinary_alert_recipient_rotations (
 credential_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 request_sha256 TEXT NOT NULL,
 nonce_sha256 TEXT NOT NULL UNIQUE,
 previous_registration_id TEXT NOT NULL,
 registration_id TEXT NOT NULL,
 recipient_generation INTEGER NOT NULL,
 committed_at_ms INTEGER NOT NULL,
 PRIMARY KEY(credential_id,operation_id)
);

CREATE INDEX ordinary_alert_recipient_rotation_history
 ON ordinary_alert_recipient_rotations(committed_at_ms);

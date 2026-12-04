-- No existing registration implicitly acquires an ordinary per-channel proof.
CREATE TABLE ordinary_alert_consent_challenges (
 nonce_sha256 TEXT PRIMARY KEY,
 credential_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 pairing_generation TEXT NOT NULL,
 request_sha256 TEXT NOT NULL,
 deadline_ms INTEGER NOT NULL
);
CREATE INDEX ordinary_alert_consent_challenge_deadline ON ordinary_alert_consent_challenges(deadline_ms);
CREATE INDEX ordinary_alert_consent_challenge_owner ON ordinary_alert_consent_challenges(credential_id);

CREATE TABLE ordinary_alert_consent_receipts (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,
 credential_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 pairing_generation TEXT NOT NULL,
 ha_install_id TEXT NOT NULL,
 device_id TEXT NOT NULL,
 profile_binding TEXT NOT NULL,
 apns_environment TEXT NOT NULL CHECK(apns_environment IN ('sandbox','production')),
 channel TEXT NOT NULL CHECK(channel IN ('ask_dj','dj_moments_v1')),
 request_sha256 TEXT NOT NULL,
 nonce_sha256 TEXT NOT NULL UNIQUE,
 registration_id TEXT NOT NULL,
 consent_generation TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('registered','withdrawn')),
 private_reply_readback INTEGER NOT NULL CHECK(private_reply_readback IN (0,1)),
 committed_at_ms INTEGER NOT NULL,
 UNIQUE(credential_id,operation_id)
);
CREATE INDEX ordinary_alert_consent_current ON ordinary_alert_consent_receipts
 (ha_install_id,device_id,profile_binding,channel,sequence DESC);
CREATE INDEX ordinary_alert_consent_history ON ordinary_alert_consent_receipts(committed_at_ms);

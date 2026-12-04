-- An ordinary Profile is established only by the authenticated mobile writer.
-- Leave earlier account identifiers, Moments preferences and receivers unchanged.
ALTER TABLE ordinary_alert_consent_challenges ADD COLUMN recipient_sha256 TEXT;

CREATE TABLE ordinary_alert_profile_bindings (
 ha_install_id TEXT NOT NULL,
 device_id TEXT NOT NULL,
 profile_binding TEXT NOT NULL,
 registration_id TEXT NOT NULL UNIQUE,
 credential_id TEXT NOT NULL,
 pair_binding TEXT NOT NULL,
 pairing_generation TEXT NOT NULL,
 core_key_thumbprint TEXT NOT NULL,
 apns_environment TEXT NOT NULL CHECK(apns_environment IN ('sandbox','production')),
 apns_token_hash TEXT NOT NULL,
 ha_user_hash TEXT NOT NULL,
 PRIMARY KEY(ha_install_id,device_id)
);

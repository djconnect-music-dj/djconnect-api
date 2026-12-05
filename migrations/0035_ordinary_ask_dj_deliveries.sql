-- One immutable Ask DJ publication per paired device and server event locator.
CREATE TABLE ordinary_ask_dj_deliveries (
 publication_key TEXT PRIMARY KEY,
 ha_install_id TEXT NOT NULL,
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 pairing_generation TEXT NOT NULL,
 original_sha256 TEXT NOT NULL,
 nonce_sha256 TEXT NOT NULL UNIQUE,
 challenge_deadline_ms INTEGER NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','reserved','dispatching','provider_accepted','provider_rejected','withheld')),
 provider_status INTEGER CHECK(provider_status BETWEEN 100 AND 599)
);

CREATE INDEX ordinary_ask_dj_deliveries_expiry
 ON ordinary_ask_dj_deliveries(expires_at_ms);
CREATE INDEX ordinary_ask_dj_deliveries_install
 ON ordinary_ask_dj_deliveries(ha_install_id);

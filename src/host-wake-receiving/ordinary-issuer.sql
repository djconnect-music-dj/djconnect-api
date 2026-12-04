-- Qualification schema for a pre-SDK native enrollment admission. A row is
-- never a native key enrollment, send grant or provider delivery record.
CREATE TABLE ordinary_host_wake_enrollment_offers (
 credential_id TEXT NOT NULL,
 credential_hash TEXT NOT NULL,
 ha_install_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 witness_operation_id TEXT NOT NULL,
 paired_transport_sha256 TEXT NOT NULL,
 original_json TEXT NOT NULL,
 assertion_counter INTEGER NOT NULL,
 platform TEXT NOT NULL CHECK(platform IN('ios','ipados')),
 apns_environment TEXT NOT NULL CHECK(apns_environment IN('sandbox','production')),
 distribution_receipt_sha256 TEXT NOT NULL,
 provider_key_id TEXT NOT NULL,
 offer_id TEXT NOT NULL UNIQUE,
 expires_at_ms INTEGER NOT NULL,
 PRIMARY KEY(credential_id,transport_operation_id,witness_operation_id)
);
CREATE INDEX ordinary_host_wake_offers_expiry ON ordinary_host_wake_enrollment_offers(expires_at_ms);

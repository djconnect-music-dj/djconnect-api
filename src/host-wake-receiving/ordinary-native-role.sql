-- Qualification schema for ordinary native key-role verification only.
CREATE TABLE ordinary_host_wake_role_jobs (
 credential_id TEXT NOT NULL,
 credential_hash TEXT NOT NULL,
 ha_install_id TEXT NOT NULL,
 offer_id TEXT NOT NULL,
 role_operation_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 pairing_generation TEXT NOT NULL,
 native_key_sha256 TEXT NOT NULL,
 consent_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 distribution_receipt_sha256 TEXT NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN('pending','verifying','verified','unknown')),
 claim_id TEXT,
 role_receipt_json TEXT,
 native_public_key_spki_b64 TEXT,
 native_evidence_expires_at_ms INTEGER,
 native_assertion_counter INTEGER NOT NULL DEFAULT 0 CHECK(native_assertion_counter BETWEEN 0 AND 4294967295),
 role_core_public_key_spki_b64 TEXT,
 PRIMARY KEY(credential_id,offer_id),
 UNIQUE(credential_id,role_operation_id)
);
CREATE UNIQUE INDEX ordinary_host_wake_verified_native_key ON ordinary_host_wake_role_jobs(native_key_sha256) WHERE state='verified';

-- Ordinary content-free host-app wake. Runtime admission remains separately gated.

-- Qualification schema. This attested consent witness is not a native role or API issuer.
CREATE TABLE host_wake_ordinary_witnesses (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 consent_generation TEXT NOT NULL,
 paired_transport_sha256 TEXT NOT NULL,
 original_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 original_expires_at_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','verifying','verified','retired','unknown')),
 claim_id TEXT,
 assertion_counter INTEGER,
 asserted_bundle_version TEXT,
 role_core_public_key_spki_b64 TEXT,
 PRIMARY KEY(credential_id,transport_operation_id,operation_id)
);
CREATE INDEX host_wake_ordinary_witness_expiry ON host_wake_ordinary_witnesses(original_expires_at_ms);
CREATE TABLE host_wake_ordinary_counters (
 apple_key_sha256 TEXT PRIMARY KEY,
 counter INTEGER NOT NULL CHECK(counter>0 AND counter<=4294967295),
 expires_at_ms INTEGER NOT NULL,
 claim_id TEXT NOT NULL
);
CREATE TABLE host_wake_ordinary_withdrawals (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 consent_generation TEXT NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 PRIMARY KEY(credential_id,transport_operation_id,consent_generation)
);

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
 native_assertion_claim_id TEXT,
 role_core_public_key_spki_b64 TEXT,
 PRIMARY KEY(credential_id,offer_id),
 UNIQUE(credential_id,role_operation_id)
);
CREATE UNIQUE INDEX ordinary_host_wake_stable_core_role ON ordinary_host_wake_role_jobs(credential_id,transport_operation_id,pairing_generation) WHERE state='verified';
CREATE UNIQUE INDEX ordinary_host_wake_verified_native_key ON ordinary_host_wake_role_jobs(native_key_sha256) WHERE state='verified';

-- Isolated qualification schema for genuine ordinary native APNs registrations.
CREATE TABLE ordinary_host_wake_targets (
 credential_id TEXT NOT NULL,
 role_operation_id TEXT NOT NULL,
 purpose_id TEXT NOT NULL,
 register_operation_id TEXT NOT NULL,
 original_json TEXT NOT NULL,
 witness_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 distribution_receipt_sha256 TEXT NOT NULL,
 challenge_expires_at_ms INTEGER NOT NULL,
 purpose_expires_at_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','registered','withdrawn')),
 token_ciphertext TEXT,
 token_nonce TEXT,
 PRIMARY KEY(credential_id,role_operation_id,purpose_id),
 UNIQUE(credential_id,role_operation_id,register_operation_id),
 FOREIGN KEY(credential_id,role_operation_id) REFERENCES ordinary_host_wake_role_jobs(credential_id,role_operation_id)
);
CREATE INDEX ordinary_host_wake_target_expiry ON ordinary_host_wake_targets(purpose_expires_at_ms);
CREATE TABLE ordinary_host_wake_attempts (
 credential_id TEXT NOT NULL,
 role_operation_id TEXT NOT NULL,
 wake_operation_id TEXT NOT NULL,
 command_digest TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 deadline_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','dispatch_started','provider_accepted','provider_rejected','unknown')),
 claim_id TEXT,
 provider_status INTEGER,
 PRIMARY KEY(credential_id,role_operation_id,wake_operation_id)
);

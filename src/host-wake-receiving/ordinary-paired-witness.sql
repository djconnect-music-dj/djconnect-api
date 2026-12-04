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

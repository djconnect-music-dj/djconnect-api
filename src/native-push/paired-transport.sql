-- Qualification schema for a neutral, device-bound first-key original.
-- A protected composition must select this alongside both paired participants.
CREATE TABLE native_paired_transport_originals (
 credential_id TEXT NOT NULL,
 credential_hash TEXT NOT NULL,
 ha_install_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 pairing_generation TEXT NOT NULL,
 pair_binding TEXT NOT NULL,
 original_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 challenge_expires_at_ms INTEGER NOT NULL,
 apple_policy_sha256 TEXT,
 core_public_spki TEXT,
 evidence_expires_at_ms INTEGER,
 apple_key_sha256 TEXT UNIQUE,
 receipt_json TEXT,
 retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
 retirement_reason TEXT CHECK (retirement_reason IN ('expired','withdrawn')),
 PRIMARY KEY (credential_id, operation_id)
);
CREATE UNIQUE INDEX native_paired_transport_current_generation
 ON native_paired_transport_originals(credential_id,pair_binding,pairing_generation) WHERE retired=0;

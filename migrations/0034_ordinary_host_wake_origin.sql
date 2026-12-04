-- Short-lived, one-use host-origin evidence. This stores no origin URL,
-- provider token or sending authority.
CREATE TABLE ordinary_host_wake_origin_challenges (
 challenge_id TEXT PRIMARY KEY NOT NULL,
 credential_id TEXT NOT NULL,
 role_operation_id TEXT NOT NULL,
 apple_key_sha256 TEXT NOT NULL,
 original_json TEXT NOT NULL,
 witness_sha256 TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 proof_expires_at_ms INTEGER NOT NULL,
 proof_counter INTEGER CHECK(proof_counter BETWEEN 1 AND 4294967295),
 FOREIGN KEY(credential_id,role_operation_id)
  REFERENCES ordinary_host_wake_role_jobs(credential_id,role_operation_id)
);
CREATE INDEX ordinary_host_wake_origin_pending
 ON ordinary_host_wake_origin_challenges(credential_id) WHERE proof_counter IS NULL;
CREATE INDEX ordinary_host_wake_origin_expiration ON ordinary_host_wake_origin_challenges(proof_expires_at_ms);

-- One replay fence per already enrolled Apple key. The short proof rows
-- can expire without making an earlier assertion counter usable again.
CREATE TABLE ordinary_host_wake_origin_counters (
 apple_key_sha256 TEXT PRIMARY KEY NOT NULL,
 proof_counter INTEGER NOT NULL CHECK(proof_counter BETWEEN 1 AND 4294967295),
 challenge_id TEXT NOT NULL,
 retain_until_ms INTEGER NOT NULL
);
CREATE INDEX ordinary_host_wake_origin_counter_expiration ON ordinary_host_wake_origin_counters(retain_until_ms);

-- Retain the origin proof reference with the native target. Existing
-- unqualified rows are never silently upgraded into verified targets.
ALTER TABLE ordinary_host_wake_targets ADD COLUMN paired_origin_challenge_id TEXT;
CREATE UNIQUE INDEX ordinary_host_wake_target_paired_origin
 ON ordinary_host_wake_targets(paired_origin_challenge_id) WHERE paired_origin_challenge_id IS NOT NULL;

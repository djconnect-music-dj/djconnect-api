-- Only the common public receipt certificates and the independently verified
-- Apple evidence ceiling. Never retain device certificates, proof or receipt.
-- Earlier roles have no independent ceiling and cannot outlive their old bound.
ALTER TABLE ordinary_host_wake_role_jobs ADD COLUMN apple_evidence_expires_at_ms INTEGER
 CHECK (apple_evidence_expires_at_ms IS NULL OR apple_evidence_expires_at_ms > 0);
ALTER TABLE ordinary_host_wake_role_jobs ADD COLUMN receipt_issuer_b64 TEXT
 CHECK (receipt_issuer_b64 IS NULL OR length(receipt_issuer_b64) BETWEEN 1 AND 10924);
ALTER TABLE ordinary_host_wake_role_jobs ADD COLUMN receipt_signer_b64 TEXT
 CHECK (receipt_signer_b64 IS NULL OR length(receipt_signer_b64) BETWEEN 1 AND 10924);
ALTER TABLE ordinary_host_wake_role_jobs ADD COLUMN status_retry_after_ms INTEGER NOT NULL DEFAULT 0;

-- A challenge reveals only the wake digest. Pin the eligible origin proof
-- references at issue and clear them on claim. Never adopt a later target.
ALTER TABLE ordinary_host_wake_attempts ADD COLUMN admitted_origins_json TEXT
 CHECK (admitted_origins_json IS NULL OR (json_type(admitted_origins_json)='array'
  AND json_array_length(admitted_origins_json) BETWEEN 1 AND 64));

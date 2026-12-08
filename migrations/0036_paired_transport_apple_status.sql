-- Retain only the public common Apple receipt-signer certificates. Never
-- store the device attestation, Apple key ID, or raw risk receipt here.
CREATE TABLE native_paired_transport_apple_status (
 credential_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 first_receipt_json TEXT NOT NULL,
 issuer_b64 TEXT NOT NULL CHECK (length(issuer_b64) BETWEEN 1 AND 10924),
 signer_b64 TEXT NOT NULL CHECK (length(signer_b64) BETWEEN 1 AND 10924),
 apple_evidence_expires_at_ms INTEGER NOT NULL,
 retry_after_ms INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY (credential_id, operation_id),
 FOREIGN KEY (credential_id, operation_id)
  REFERENCES native_paired_transport_originals(credential_id, operation_id) ON DELETE CASCADE
);

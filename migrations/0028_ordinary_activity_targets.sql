-- Qualification only. No public mount or APNs permissions are enabled by this schema.
CREATE TABLE ordinary_activity_roles (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 role_core_public_key_spki_b64 TEXT NOT NULL,
 role_core_key_thumbprint TEXT NOT NULL,
 apple_key_sha256 TEXT NOT NULL,
 apple_counter INTEGER NOT NULL CHECK(apple_counter>0 AND apple_counter<=4294967295),
 claim_id TEXT NOT NULL,
 PRIMARY KEY(credential_id,transport_operation_id)
);
CREATE TABLE ordinary_activity_target_attempts (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 original_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 deadline_ms INTEGER NOT NULL,
 PRIMARY KEY(credential_id,transport_operation_id,operation_id)
);
CREATE INDEX ordinary_activity_attempt_expiry ON ordinary_activity_target_attempts(deadline_ms);
CREATE TABLE ordinary_activity_targets (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 activity_id TEXT NOT NULL,
 registration_operation_id TEXT NOT NULL,
 consent_generation TEXT NOT NULL,
 session_binding_sha256 TEXT NOT NULL,
 immutable_scope_json TEXT NOT NULL,
 original_json TEXT NOT NULL,
 attributes_utf8_b64u TEXT NOT NULL,
 distribution_receipt_sha256 TEXT NOT NULL,
 expires_at_ms INTEGER NOT NULL,
 token_ciphertext TEXT NOT NULL,
 token_nonce TEXT NOT NULL,
 PRIMARY KEY(credential_id,transport_operation_id,activity_id),
 FOREIGN KEY(credential_id,transport_operation_id) REFERENCES ordinary_activity_roles(credential_id,transport_operation_id)
);
CREATE UNIQUE INDEX ordinary_activity_one_native_id_per_presentation ON ordinary_activity_targets(credential_id,transport_operation_id,
 json_extract(original_json,'$.presentation_id'),json_extract(original_json,'$.presentation_generation'));
CREATE TABLE ordinary_activity_consent_withdrawals (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 consent_generation TEXT NOT NULL,
 PRIMARY KEY(credential_id,transport_operation_id,consent_generation)
);
CREATE TABLE ordinary_activity_end_attempts (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 activity_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 request_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 deadline_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN('pending','dispatch_started','provider_accepted','provider_rejected','unknown')),
 claim_id TEXT,
 provider_status INTEGER,
 PRIMARY KEY(credential_id,transport_operation_id,operation_id)
);
CREATE UNIQUE INDEX ordinary_activity_only_one_terminal_end ON ordinary_activity_end_attempts(credential_id,transport_operation_id,activity_id)
 WHERE state<>'pending';

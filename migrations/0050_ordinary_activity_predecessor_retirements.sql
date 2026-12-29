-- Close the exact prior display without changing the paired channel choice.
CREATE TABLE ordinary_activity_predecessor_retirements (
 credential_id TEXT NOT NULL,
 pair_binding TEXT NOT NULL,
 consent_generation TEXT NOT NULL,
 session_binding_sha256 TEXT NOT NULL,
 authorize_request_sha256 TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 PRIMARY KEY(credential_id,pair_binding,session_binding_sha256,authorize_request_sha256),
 UNIQUE(credential_id,pair_binding,operation_id)
);

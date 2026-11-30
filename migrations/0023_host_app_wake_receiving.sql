-- Install the existing private host-app wake schema without granting any enrollment.
-- Run-time admission still requires every exact guard, a current original purpose and native proof.

-- coordinator/host-app-wake/schema.sql
CREATE TABLE IF NOT EXISTS host_app_wake_purposes (
 purpose_id TEXT PRIMARY KEY,
 scope_json TEXT NOT NULL,
 credential_hash TEXT NOT NULL UNIQUE,
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 max_operations INTEGER NOT NULL,
 max_wakes INTEGER NOT NULL,
 host_bundle TEXT NOT NULL,
 install_id TEXT NOT NULL,
 environment TEXT NOT NULL,
 withdrawn INTEGER NOT NULL DEFAULT 0 CHECK(withdrawn IN(0,1)),
 generation TEXT,
 revision INTEGER NOT NULL DEFAULT 0,
 ciphertext TEXT,
 nonce TEXT,
 claim_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_app_wake_operations (
 purpose_id TEXT NOT NULL REFERENCES host_app_wake_purposes(purpose_id),
 operation_id TEXT NOT NULL,
 request_hash TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN('register','wake')),
 claim_id TEXT NOT NULL,
 generation TEXT NOT NULL,
 revision INTEGER NOT NULL,
 accepted_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 outcome TEXT NOT NULL,
 provider_status INTEGER,
 PRIMARY KEY(purpose_id,operation_id)
);
CREATE INDEX IF NOT EXISTS host_app_wake_rate ON host_app_wake_operations(accepted_at,kind);

-- coordinator/host-app-wake-receiving/schema.sql
CREATE TABLE IF NOT EXISTS host_wake_operator_authorizations (
 authorization_id TEXT PRIMARY KEY,
 operation_id TEXT NOT NULL UNIQUE,
 request_hash TEXT NOT NULL,
 core_install_token_record_id TEXT NOT NULL REFERENCES install_tokens(id),
 ha_install_id TEXT NOT NULL,
 authorization_json TEXT NOT NULL,
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN('authorized','expired','withdrawn')),
 accepted_at INTEGER NOT NULL,
 original_request_expires_at INTEGER NOT NULL,
 CHECK(expires_at>issued_at)
);
CREATE TABLE IF NOT EXISTS host_wake_issuer_once (
 authorization_id TEXT NOT NULL REFERENCES host_wake_operator_authorizations(authorization_id),
 core_purpose_id TEXT NOT NULL,
 issuer_operation_id TEXT NOT NULL UNIQUE,
 native_proof_kind TEXT NOT NULL CHECK(native_proof_kind IN('app_attest_attestation','app_attest_assertion')),
 claim_id TEXT NOT NULL,
 request_hash TEXT NOT NULL,
 original_json TEXT NOT NULL,
 private_purpose_id TEXT NOT NULL UNIQUE,
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 accepted_at INTEGER NOT NULL,
 original_request_expires_at INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN('reserved','issued','expired','unknown','withdrawn')),
 PRIMARY KEY(authorization_id,core_purpose_id)
);
CREATE TABLE IF NOT EXISTS host_wake_native_jobs (
 challenge_id TEXT PRIMARY KEY,
 private_job_id TEXT NOT NULL UNIQUE,
 authorization_id TEXT NOT NULL,
 core_purpose_id TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 generation TEXT NOT NULL,
 revision INTEGER NOT NULL,
 request_hash TEXT NOT NULL,
 original_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 proof_kind TEXT NOT NULL CHECK(proof_kind IN('app_attest_attestation','app_attest_assertion')),
 verification_claim TEXT,
 captured_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN('reserved','verifying','verified','rejected','expired','unknown','withdrawn')),
 -- One original semantic registration has one noncejob, including UNKNOWN.
 UNIQUE(authorization_id,core_purpose_id,operation_id,generation,revision),
 FOREIGN KEY(authorization_id,core_purpose_id) REFERENCES host_wake_issuer_once(authorization_id,core_purpose_id)
);
-- No enrollment writer/factory is admitted by this schema. Only the eventual
-- verified enrollment/signing-policy composition may create these records.
CREATE TABLE IF NOT EXISTS host_wake_native_enrollments (
 native_key_ref TEXT PRIMARY KEY,
 native_key_id_b64 TEXT NOT NULL UNIQUE,
 public_key_spki_b64 TEXT NOT NULL,
 assertion_policy_json TEXT,
 native_policy_json TEXT,
 enrollment_job_id TEXT,
 enrollment_claim TEXT,
 receipt_ciphertext TEXT,
 receipt_nonce TEXT,
 receipt_created_at INTEGER,
 common_status_checked_at INTEGER,
 common_status_expires_at INTEGER,
 counter_claim TEXT,
 host_bundle TEXT NOT NULL,
 install_id TEXT NOT NULL,
 platform TEXT NOT NULL CHECK(platform IN('ios','ipados')),
 environment TEXT NOT NULL CHECK(environment IN('sandbox','production')),
 identity_policy_sha256 TEXT NOT NULL,
 deployment_policy_sha256 TEXT NOT NULL,
 enrollment_receipt_sha256 TEXT NOT NULL,
 signed_environment_receipt_sha256 TEXT NOT NULL,
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 counter INTEGER NOT NULL CHECK(counter>=0),
 disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN(0,1))
);
CREATE TABLE IF NOT EXISTS host_wake_native_verifications (
 challenge_id TEXT PRIMARY KEY REFERENCES host_wake_native_jobs(challenge_id),
 private_job_id TEXT NOT NULL,
 native_key_ref TEXT NOT NULL REFERENCES host_wake_native_enrollments(native_key_ref),
 verified_counter INTEGER NOT NULL CHECK(verified_counter>=0),
 verified_at INTEGER NOT NULL,
 commit_claim TEXT,
 original_json TEXT NOT NULL,
 consumed_at INTEGER,
 register_operation_id TEXT,
 register_claim_id TEXT,
 CHECK((consumed_at IS NULL AND register_operation_id IS NULL AND register_claim_id IS NULL) OR (consumed_at IS NOT NULL AND register_operation_id IS NOT NULL AND register_claim_id IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS host_wake_receiving_intents (
 authorization_id TEXT NOT NULL,
 core_purpose_id TEXT NOT NULL,
 issuer_operation_id TEXT NOT NULL,
 route TEXT NOT NULL,
 claim_id TEXT NOT NULL,
 request_hash TEXT,
 captured_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN('reserved','completed','expired','unknown','withdrawn')),
 PRIMARY KEY(authorization_id,core_purpose_id,issuer_operation_id,route),
 FOREIGN KEY(authorization_id) REFERENCES host_wake_operator_authorizations(authorization_id)
);

-- A negative child closure can precede issuer insertion. It never creates an
-- issuer/original/capability and remains a permanent no-reopen fence.
CREATE TABLE IF NOT EXISTS host_wake_child_withdrawals (
 authorization_id TEXT NOT NULL REFERENCES host_wake_operator_authorizations(authorization_id),
 core_purpose_id TEXT NOT NULL,
 PRIMARY KEY(authorization_id,core_purpose_id)
);

-- PENDING is a custodian policy, never an enrolled key or a positive proof.
CREATE TABLE IF NOT EXISTS host_wake_native_pending_policies (
 native_key_ref TEXT PRIMARY KEY,
 native_key_id_b64 TEXT NOT NULL UNIQUE,
 authorization_id TEXT NOT NULL REFERENCES host_wake_operator_authorizations(authorization_id),
 operation_id TEXT NOT NULL UNIQUE,
 request_hash TEXT NOT NULL,
 policy_json TEXT NOT NULL,
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN('pending','enrolled','withdrawn','expired')),
 original_request_expires_at INTEGER NOT NULL,
 enrollment_claim TEXT,
 attestation_job_id TEXT UNIQUE,
 CHECK(expires_at>issued_at)
);

-- coordinator/host-app-wake-receiving/eligibility-view.sql
CREATE VIEW IF NOT EXISTS host_wake_current_verified_targets AS
SELECT s.private_purpose_id, j.challenge_id, j.operation_id AS semantic_operation_id, j.generation, j.revision, v.consumed_at, v.register_claim_id FROM host_wake_issuer_once s
  JOIN host_wake_operator_authorizations a ON a.authorization_id=s.authorization_id
  JOIN install_tokens i ON i.id=a.core_install_token_record_id AND i.ha_install_id=a.ha_install_id
  JOIN host_app_wake_purposes p ON p.purpose_id=s.private_purpose_id
  JOIN host_wake_native_jobs j ON j.authorization_id=s.authorization_id AND j.core_purpose_id=s.core_purpose_id
  JOIN host_wake_native_verifications v ON v.challenge_id=j.challenge_id
  JOIN host_wake_native_enrollments n ON n.native_key_ref=v.native_key_ref
  WHERE (
   1=1
   AND s.private_purpose_id=p.purpose_id
   AND s.outcome='issued' AND s.native_proof_kind=j.proof_kind
   AND a.outcome='authorized'
   AND i.disabled=0
   AND a.issued_at<=CAST(unixepoch('subsec')*1000 AS INTEGER)
   AND a.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
   AND s.issued_at<=CAST(unixepoch('subsec')*1000 AS INTEGER)
  )
  AND (
   s.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
   AND p.withdrawn=0
   AND p.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
   AND p.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
   AND p.generation=j.generation
   AND p.revision=j.revision
   AND j.generation=p.generation
   AND j.revision=p.revision
  )
  AND (
   j.outcome='verified' AND v.private_job_id=j.private_job_id
   AND ((j.proof_kind='app_attest_assertion' AND v.verified_counter>0) OR(j.proof_kind='app_attest_attestation' AND v.verified_counter=0))
   AND j.original_json=s.original_json
   AND v.original_json=j.original_json
   AND n.native_key_ref=json_extract(a.authorization_json,'$.native_key_ref')
   AND n.disabled=0
   AND n.counter>=v.verified_counter
   AND length(n.native_key_id_b64)=44
   AND substr(n.native_key_id_b64,44,1)='='
  )
  AND (
   substr(n.native_key_id_b64,1,43) NOT GLOB '*[^A-Za-z0-9+/]*'
   AND substr(n.native_key_id_b64,43,1) IN ('A','E','I','M','Q','U','Y','c','g','k','o','s','w','0','4','8')
   AND length(n.enrollment_receipt_sha256)=64
   AND n.enrollment_receipt_sha256 NOT GLOB '*[^a-f0-9]*'
   AND length(n.signed_environment_receipt_sha256)=64
   AND n.signed_environment_receipt_sha256 NOT GLOB '*[^a-f0-9]*'
   AND n.issued_at<=CAST(unixepoch('subsec')*1000 AS INTEGER)
   AND n.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  )
  AND (
   n.host_bundle=p.host_bundle
   AND n.install_id=p.install_id
   AND n.environment=p.environment
   AND n.host_bundle=json_extract(j.original_json,'$.target.host_bundle_id')
   AND n.install_id=json_extract(j.original_json,'$.target.installation_id')
   AND n.platform=json_extract(j.original_json,'$.platform')
   AND n.environment=json_extract(j.original_json,'$.apns_environment')
   AND n.native_key_id_b64=json_extract(j.original_json,'$.native_key_id_b64')
  )
  AND (
   n.identity_policy_sha256=json_extract(j.original_json,'$.identity_policy_sha256')
   AND n.deployment_policy_sha256=json_extract(j.original_json,'$.deployment_policy_sha256')
   AND n.identity_policy_sha256=json_extract(a.authorization_json,'$.identity_policy_sha256')
   AND n.deployment_policy_sha256=json_extract(a.authorization_json,'$.deployment_policy_sha256')
   AND json_extract(p.scope_json,'$.owner_binding')=json_extract(j.original_json,'$.owner_binding')
   AND json_extract(p.scope_json,'$.device_binding')=json_extract(j.original_json,'$.device_binding')
   AND json_extract(p.scope_json,'$.source_binding')=json_extract(j.original_json,'$.source_binding')
  )
 AND (n.native_policy_json IS NOT NULL AND EXISTS(SELECT 1 FROM host_wake_native_pending_policies np WHERE np.native_key_ref=n.native_key_ref AND np.policy_json=n.native_policy_json AND np.authorization_id=a.authorization_id AND np.outcome='enrolled' AND np.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)))
 AND (v.verified_at>=j.captured_at AND v.verified_at<j.expires_at)
 AND (j.operation_id=json_extract(j.original_json,'$.operation_id') AND j.generation=json_extract(j.original_json,'$.generation') AND j.revision=json_extract(j.original_json,'$.revision'));

-- coordinator/host-app-wake-receiving/issuer-guard.sql
CREATE TRIGGER IF NOT EXISTS host_wake_receiving_issuer_guard
BEFORE INSERT ON host_app_wake_purposes
BEGIN
 SELECT RAISE(ABORT,'host_wake_issuer_eligibility')
 WHERE NOT EXISTS(
  SELECT 1 FROM host_wake_issuer_once s
  JOIN host_wake_operator_authorizations a ON a.authorization_id=s.authorization_id
  JOIN install_tokens i ON i.id=a.core_install_token_record_id AND i.ha_install_id=a.ha_install_id
  WHERE s.private_purpose_id=NEW.purpose_id AND s.outcome='reserved' AND a.outcome='authorized' AND i.disabled=0
  AND s.original_request_expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND s.issued_at<=CAST(unixepoch('subsec')*1000 AS INTEGER) AND s.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND a.issued_at<=CAST(unixepoch('subsec')*1000 AS INTEGER) AND a.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND NEW.issued_at=s.issued_at AND NEW.expires_at=s.expires_at
  AND NEW.host_bundle=json_extract(s.original_json,'$.target.host_bundle_id')
  AND NEW.install_id=json_extract(s.original_json,'$.target.installation_id')
  AND NEW.environment=json_extract(s.original_json,'$.apns_environment')
  AND json_extract(NEW.scope_json,'$.owner_binding')=json_extract(s.original_json,'$.owner_binding')
  AND json_extract(NEW.scope_json,'$.device_binding')=json_extract(s.original_json,'$.device_binding')
  AND json_extract(NEW.scope_json,'$.source_binding')=json_extract(s.original_json,'$.source_binding')
  AND json_extract(NEW.scope_json,'$.platform')=json_extract(s.original_json,'$.platform')
  AND json_extract(NEW.scope_json,'$.display_expires_at_ms')=json_extract(s.original_json,'$.original_display_expires_at_ms')
  AND NEW.max_operations=json_extract(a.authorization_json,'$.max_operations')
  AND NEW.max_wakes=json_extract(a.authorization_json,'$.max_reserved_sends')
  AND NOT EXISTS(SELECT 1 FROM host_wake_child_withdrawals f WHERE f.authorization_id=s.authorization_id AND f.core_purpose_id=s.core_purpose_id)
 );
END;

-- coordinator/host-app-wake-receiving/registration-guard.sql
CREATE TRIGGER IF NOT EXISTS host_wake_receiving_registration_guard
BEFORE UPDATE OF outcome ON host_app_wake_operations
WHEN NEW.outcome='registered' AND OLD.outcome='conflict'
BEGIN
 SELECT RAISE(ABORT,'host_wake_registration_eligibility')
 WHERE NEW.kind!='register' OR NEW.expires_at<=CAST(unixepoch('subsec')*1000 AS INTEGER)
 OR NOT EXISTS(SELECT 1 FROM host_wake_current_verified_targets e
  WHERE e.private_purpose_id=NEW.purpose_id AND e.semantic_operation_id=NEW.operation_id
  AND e.generation=NEW.generation AND e.revision=NEW.revision AND e.consumed_at IS NULL);
 UPDATE host_wake_native_verifications
 SET consumed_at=CAST(unixepoch('subsec')*1000 AS INTEGER),register_operation_id=NEW.operation_id,register_claim_id=NEW.claim_id
 WHERE challenge_id IN(SELECT e.challenge_id FROM host_wake_current_verified_targets e
  WHERE e.private_purpose_id=NEW.purpose_id AND e.semantic_operation_id=NEW.operation_id
  AND e.generation=NEW.generation AND e.revision=NEW.revision AND e.consumed_at IS NULL);
END;

-- coordinator/host-app-wake-receiving/dispatch-guard.sql
CREATE TRIGGER IF NOT EXISTS host_wake_receiving_dispatch_guard
BEFORE UPDATE OF outcome ON host_app_wake_operations
WHEN NEW.outcome='dispatch_started' AND OLD.outcome='reserved'
BEGIN
 SELECT RAISE(ABORT,'host_wake_dispatch_eligibility')
 WHERE NEW.kind!='wake' OR NEW.expires_at<=CAST(unixepoch('subsec')*1000 AS INTEGER)
 OR NOT EXISTS(SELECT 1 FROM host_wake_current_verified_targets e
  WHERE e.private_purpose_id=NEW.purpose_id AND e.generation=NEW.generation AND e.revision=NEW.revision
  AND e.consumed_at IS NOT NULL
  AND EXISTS(SELECT 1 FROM host_app_wake_operations r WHERE r.purpose_id=NEW.purpose_id
   AND r.operation_id=e.semantic_operation_id AND r.kind='register' AND r.outcome='registered' AND r.claim_id=e.register_claim_id));
END;

-- coordinator/host-app-wake-receiving/native-first-job-guard.sql
CREATE TRIGGER IF NOT EXISTS host_wake_native_first_job_guard
BEFORE INSERT ON host_wake_native_jobs WHEN NEW.proof_kind='app_attest_attestation'
BEGIN
 SELECT RAISE(ABORT,'host_wake_native_policy_job_consumed') WHERE NOT EXISTS(
  SELECT 1 FROM host_wake_native_pending_policies p JOIN host_wake_operator_authorizations a ON a.authorization_id=p.authorization_id
  JOIN install_tokens i ON i.id=a.core_install_token_record_id AND i.ha_install_id=a.ha_install_id
  WHERE p.authorization_id=NEW.authorization_id AND p.native_key_ref=json_extract(a.authorization_json,'$.native_key_ref')
  AND p.native_key_id_b64=json_extract(NEW.original_json,'$.native_key_id_b64') AND p.outcome='pending' AND p.attestation_job_id IS NULL
  AND p.issued_at<=CAST(unixepoch('subsec')*1000 AS INTEGER) AND p.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND a.outcome='authorized' AND i.disabled=0 AND a.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
 );
 UPDATE host_wake_native_pending_policies SET attestation_job_id=NEW.private_job_id WHERE authorization_id=NEW.authorization_id
 AND native_key_id_b64=json_extract(NEW.original_json,'$.native_key_id_b64') AND outcome='pending' AND attestation_job_id IS NULL;
END;

-- coordinator/host-app-wake-receiving/native-first-proof-guard.sql
CREATE TRIGGER IF NOT EXISTS host_wake_native_first_proof_guard
BEFORE INSERT ON host_wake_native_verifications WHEN NEW.verified_counter=0
BEGIN
 SELECT RAISE(ABORT,'host_wake_native_first_proof_context') WHERE NOT EXISTS(
  SELECT 1 FROM host_wake_native_jobs j JOIN host_wake_native_enrollments n ON n.native_key_ref=NEW.native_key_ref
  JOIN host_wake_native_pending_policies p ON p.native_key_ref=n.native_key_ref
  JOIN host_wake_operator_authorizations a ON a.authorization_id=j.authorization_id
  JOIN install_tokens i ON i.id=a.core_install_token_record_id AND i.ha_install_id=a.ha_install_id
  JOIN host_wake_issuer_once s ON s.authorization_id=j.authorization_id AND s.core_purpose_id=j.core_purpose_id
  WHERE j.challenge_id=NEW.challenge_id AND j.private_job_id=NEW.private_job_id AND j.original_json=NEW.original_json
  AND j.proof_kind='app_attest_attestation' AND j.outcome='verifying' AND j.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND NEW.verified_at>=j.captured_at AND NEW.verified_at<j.expires_at AND NEW.consumed_at IS NULL
  AND n.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND n.common_status_checked_at<=NEW.verified_at AND NEW.verified_at<n.common_status_expires_at
  AND n.common_status_expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND n.expires_at<=n.common_status_expires_at
  AND n.enrollment_job_id=j.private_job_id AND n.enrollment_claim=NEW.commit_claim AND n.counter=0 AND n.disabled=0
  AND p.outcome='enrolled' AND p.attestation_job_id=j.private_job_id AND p.enrollment_claim=NEW.commit_claim AND p.policy_json=n.native_policy_json
  AND p.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND a.outcome='authorized' AND a.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND i.disabled=0 AND s.native_proof_kind='app_attest_attestation' AND s.outcome='issued' AND s.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND s.original_json=j.original_json
 );
END;

-- coordinator/host-app-wake-receiving/native-key-insert-guard.sql
CREATE TRIGGER IF NOT EXISTS host_wake_native_key_insert_guard
BEFORE INSERT ON host_wake_native_enrollments WHEN NEW.native_policy_json IS NOT NULL
BEGIN
 SELECT RAISE(ABORT,'host_wake_native_enrollment_context') WHERE NOT EXISTS(
  SELECT 1 FROM host_wake_native_pending_policies p JOIN host_wake_native_jobs j ON j.private_job_id=p.attestation_job_id
  JOIN host_wake_operator_authorizations a ON a.authorization_id=p.authorization_id
  JOIN install_tokens i ON i.id=a.core_install_token_record_id AND i.ha_install_id=a.ha_install_id
  JOIN host_wake_issuer_once s ON s.authorization_id=j.authorization_id AND s.core_purpose_id=j.core_purpose_id
  WHERE p.native_key_ref=NEW.native_key_ref AND p.policy_json=NEW.native_policy_json AND p.native_key_id_b64=NEW.native_key_id_b64
  AND p.outcome='enrolled' AND p.enrollment_claim=NEW.enrollment_claim AND p.attestation_job_id=NEW.enrollment_job_id
  AND j.proof_kind='app_attest_attestation' AND j.outcome='verifying' AND j.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND p.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND a.outcome='authorized' AND a.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND i.disabled=0 AND s.native_proof_kind='app_attest_attestation' AND s.outcome='issued' AND s.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND s.original_json=j.original_json
  AND typeof(NEW.common_status_checked_at)='integer' AND typeof(NEW.common_status_expires_at)='integer'
  AND NEW.common_status_checked_at>=0 AND NEW.common_status_checked_at<=NEW.issued_at
  AND NEW.common_status_expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND NEW.expires_at<=NEW.common_status_expires_at
  AND NEW.counter=0 AND NEW.disabled=0 AND NEW.issued_at<=CAST(unixepoch('subsec')*1000 AS INTEGER)
  AND NEW.expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER) AND NEW.expires_at<=p.expires_at
  AND NEW.host_bundle=json_extract(p.policy_json,'$.scope.target.host_bundle_id') AND NEW.install_id=json_extract(p.policy_json,'$.scope.target.installation_id')
  AND NEW.platform=json_extract(p.policy_json,'$.scope.platform') AND NEW.environment=json_extract(p.policy_json,'$.scope.apns_environment')
  AND NEW.identity_policy_sha256=json_extract(p.policy_json,'$.scope.identity_policy_sha256') AND NEW.deployment_policy_sha256=json_extract(p.policy_json,'$.scope.deployment_policy_sha256')
  AND NEW.signed_environment_receipt_sha256=json_extract(p.policy_json,'$.signed_environment_receipt_sha256')
  AND json_extract(NEW.assertion_policy_json,'$.profile')='host_wake_apple_assertion_properties_v2'
  AND json_extract(NEW.assertion_policy_json,'$.app_identifier')=json_extract(p.policy_json,'$.app_identifier')
  AND json_extract(NEW.assertion_policy_json,'$.bundle_version')=json_extract(p.policy_json,'$.bundle_version')
  AND ((json_extract(p.policy_json,'$.profile')='host_wake_apple_properties_attestation_v2'
    AND json_extract(NEW.assertion_policy_json,'$.launch_validation_category_b64')=json_extract(p.policy_json,'$.launch_validation_category_b64'))
   OR (json_extract(p.policy_json,'$.profile')='host_wake_apple_properties_attestation_v3'
    AND EXISTS(SELECT 1 FROM json_each(p.policy_json,'$.allowed_launch_validation_categories_b64') c
     WHERE c.value=json_extract(NEW.assertion_policy_json,'$.launch_validation_category_b64'))))
 );
END;

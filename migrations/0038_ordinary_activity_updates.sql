-- Enrollment remains a separate signed ActivityKit target. A pending
-- challenge does not reserve a revision or authorize an APNs effect.
CREATE TABLE ordinary_activity_update_attempts (
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 activity_id TEXT NOT NULL,
 consent_generation TEXT NOT NULL,
 operation_id TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK(revision>0),
 source_timestamp INTEGER NOT NULL,
 activity_expires_at_ms INTEGER NOT NULL,
 request_json TEXT NOT NULL,
 challenge_json TEXT NOT NULL,
 deadline_ms INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN('pending','dispatch_started','provider_accepted','provider_rejected','unknown')),
 claim_id TEXT,
 provider_status INTEGER,
 PRIMARY KEY(credential_id,transport_operation_id,operation_id)
);
CREATE INDEX ordinary_activity_update_scope ON ordinary_activity_update_attempts(credential_id,transport_operation_id,activity_id,consent_generation,state);
CREATE INDEX ordinary_activity_update_expiry ON ordinary_activity_update_attempts(activity_expires_at_ms);

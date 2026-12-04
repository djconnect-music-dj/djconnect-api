-- Qualification schema. Deploy only with the selected paired transport and route.
CREATE TABLE app_moment_outbound_challenges (
 nonce_sha256 TEXT PRIMARY KEY,
 installation TEXT NOT NULL,
 credential_id TEXT NOT NULL,
 transport_operation_id TEXT NOT NULL,
 pairing_generation TEXT NOT NULL,
 event_sha256 TEXT NOT NULL,
 deadline_ms INTEGER NOT NULL,
 event_expires_at_ms INTEGER NOT NULL,
 consumed_at_ms INTEGER,
 UNIQUE (installation, credential_id, event_sha256)
);
CREATE INDEX app_moment_outbound_challenges_expires
 ON app_moment_outbound_challenges (event_expires_at_ms);

-- Standalone qualification schema. A protected release must select this transport.
CREATE TABLE app_moment_outbound_challenges (
  nonce_sha256 TEXT PRIMARY KEY,
  installation TEXT NOT NULL,
  credential_id TEXT NOT NULL,
  producer_generation INTEGER NOT NULL,
  producer_spki TEXT NOT NULL,
  audience TEXT NOT NULL,
  event_sha256 TEXT NOT NULL,
  deadline_ms INTEGER NOT NULL,
  event_expires_at_ms INTEGER NOT NULL,
  consumed_at_ms INTEGER,
  UNIQUE (installation, credential_id, event_sha256)
);
CREATE INDEX app_moment_outbound_challenges_expires
  ON app_moment_outbound_challenges (event_expires_at_ms);

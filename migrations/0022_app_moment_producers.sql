-- Only protected producer enrollment writes here. App registration never creates a producer.
CREATE TABLE app_moment_producers (
  installation TEXT NOT NULL,
  credential_id TEXT NOT NULL,
  audience TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK (generation > 0),
  expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
  core_public_spki TEXT NOT NULL,
  callback_origin TEXT NOT NULL,
  callback_signer_id TEXT NOT NULL,
  withdrawn INTEGER NOT NULL DEFAULT 0 CHECK (withdrawn IN (0, 1)),
  PRIMARY KEY (installation, credential_id)
);

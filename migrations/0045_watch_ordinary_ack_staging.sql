-- Optional private same-write evidence. No public receipt or recipient role.
CREATE TABLE watch_ordinary_ack_receipts_v1 (
  operation TEXT PRIMARY KEY NOT NULL,
  registration TEXT NOT NULL, installation TEXT NOT NULL, owner_hash TEXT NOT NULL,
  device TEXT NOT NULL, credential TEXT NOT NULL, topic TEXT NOT NULL,
  token_sha256 TEXT NOT NULL, nonce_sha256 TEXT NOT NULL,
  issued_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
  CHECK(expires_ms > issued_ms AND expires_ms <= issued_ms + 30000)
);
CREATE INDEX watch_ordinary_ack_receipts_v1_expiry ON watch_ordinary_ack_receipts_v1(expires_ms);

-- Inert one-use staging record. It does not guard later admission by itself.
CREATE TABLE watch_ordinary_ack_claims_v1 (
  operation TEXT PRIMARY KEY NOT NULL,
  receipt_operation TEXT NOT NULL UNIQUE,
  claim_sha256 TEXT NOT NULL UNIQUE,
  expires_ms INTEGER NOT NULL
);

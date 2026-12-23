-- Only new, exact provider attempts can gain retry state. Existing outcomes
-- retain one-shot semantics even if their provider status was transient.
ALTER TABLE ordinary_ask_dj_deliveries ADD COLUMN provider_attempts INTEGER NOT NULL DEFAULT 0
 CHECK(provider_attempts BETWEEN 0 AND 3);
ALTER TABLE ordinary_ask_dj_deliveries ADD COLUMN retry_at_ms INTEGER;
ALTER TABLE ordinary_ask_dj_deliveries ADD COLUMN retry_recipient_sha256 TEXT
 CHECK(retry_recipient_sha256 IS NULL OR length(retry_recipient_sha256)=64);

-- Protected control-plane projection; no backfill, public writes, or active owner.
-- A row is not a consent/Apple key/release grant. The stable actor requires its
-- independently signed exact lease and causal invalidation guards at use.
CREATE TABLE shared_watch_moment_owners_v1 (
 credential_id TEXT NOT NULL,
 installation TEXT NOT NULL,
 machine_generation INTEGER NOT NULL CHECK(machine_generation>0),
 receiver TEXT NOT NULL,
 incarnation TEXT NOT NULL,
 epoch INTEGER NOT NULL CHECK(epoch>0),
 key_fingerprint TEXT NOT NULL,
 pair_binding TEXT NOT NULL,
 pair_generation TEXT NOT NULL,
 profile_binding TEXT NOT NULL,
 ha_user_hash TEXT NOT NULL,
 device_id TEXT NOT NULL,
 realm TEXT NOT NULL CHECK(realm IN ('sandbox','production')),
 signed_build TEXT NOT NULL,
 release_receipt_sha256 TEXT NOT NULL,
 expires_ms INTEGER NOT NULL,
 retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)),
 PRIMARY KEY(credential_id,machine_generation)
);
CREATE INDEX shared_watch_moment_owner_active_v1 ON shared_watch_moment_owners_v1
 (installation,credential_id,retired);

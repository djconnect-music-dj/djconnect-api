-- Additive storage only. No configured release authority or activation.
CREATE TABLE apple_project_push_release_revoked_authorities (
 authority TEXT PRIMARY KEY NOT NULL CHECK(length(authority)=64)
);
CREATE TABLE apple_project_push_releases (
 authority TEXT NOT NULL CHECK(length(authority)=64),
 family TEXT NOT NULL,
 descriptor_digest TEXT NOT NULL,
 profile TEXT NOT NULL,
 platform TEXT NOT NULL,
 bundle TEXT NOT NULL,
 build TEXT NOT NULL,
 source TEXT NOT NULL,
 artifact TEXT NOT NULL,
 executable TEXT NOT NULL,
 expires_at INTEGER NOT NULL,
 descriptor TEXT NOT NULL CHECK(json_valid(descriptor) AND length(descriptor)<=4096),
 provenance_digest TEXT NOT NULL,
 retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)),
 PRIMARY KEY(authority,family)
);
CREATE INDEX apple_project_push_release_lookup ON apple_project_push_releases(authority,profile,platform,bundle,build,retired,expires_at);

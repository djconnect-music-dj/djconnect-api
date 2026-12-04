-- Project-level Apple evidence. Only the protected distribution intake selects catalog writes.
CREATE TABLE ordinary_host_wake_distributions (
 run_id TEXT NOT NULL,
 run_attempt TEXT NOT NULL,
 candidate_sha TEXT NOT NULL,
 bundle_id TEXT NOT NULL,
 build TEXT NOT NULL,
 team_id TEXT NOT NULL,
 distribution TEXT NOT NULL CHECK(distribution IN ('development','testflight')),
 apns_environment TEXT NOT NULL CHECK(apns_environment IN ('sandbox','production')),
 artifact_sha256 TEXT NOT NULL,
 signed_receipt_sha256 TEXT NOT NULL,
 receipt_json TEXT NOT NULL,
 ios INTEGER NOT NULL CHECK(ios IN(0,1)),
 ipados INTEGER NOT NULL CHECK(ipados IN(0,1)),
 retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN(0,1)),
 PRIMARY KEY(run_id,run_attempt),
 CHECK((distribution='development' AND apns_environment='sandbox') OR (distribution='testflight' AND apns_environment='production')),
 CHECK(ios=1 OR ipados=1)
);
CREATE INDEX ordinary_host_wake_distribution_build ON ordinary_host_wake_distributions(build,apns_environment,retired);

-- Project-level signed native-Mac evidence, separate from mobile membership.
-- No API recipient, installation, or device path writes this catalog.
CREATE TABLE ordinary_macos_alert_distributions (
 signed_receipt_sha256 TEXT PRIMARY KEY NOT NULL
  CHECK(length(signed_receipt_sha256)=64 AND signed_receipt_sha256 NOT GLOB '*[^a-f0-9]*'),
 run_id TEXT NOT NULL CHECK(length(run_id) BETWEEN 1 AND 20 AND run_id NOT GLOB '*[^0-9]*' AND substr(run_id,1,1)<>'0'),
 run_attempt TEXT NOT NULL CHECK(length(run_attempt) BETWEEN 1 AND 10 AND run_attempt NOT GLOB '*[^0-9]*' AND substr(run_attempt,1,1)<>'0'),
 build TEXT NOT NULL CHECK(length(build) BETWEEN 1 AND 20 AND build NOT GLOB '*[^0-9]*' AND substr(build,1,1)<>'0'),
 receipt_json TEXT NOT NULL CHECK(json_valid(receipt_json) AND length(receipt_json)<=4096),
 intake_provenance_json TEXT NOT NULL CHECK(json_valid(intake_provenance_json) AND length(intake_provenance_json)<=4096),
 retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)),
 UNIQUE(run_id,run_attempt)
);
CREATE INDEX ordinary_macos_alert_build ON ordinary_macos_alert_distributions(build,retired);

"""Synthetic protected Mac sign-only artifact, with real SQLite intake."""

import sqlite3
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from ingest_ordinary_distributions import catch_up_ordinary_distributions
from ordinary_macos_signed_distribution import (
    MAC_ARTIFACT, MAC_RELEASE_ENVIRONMENT, MAC_WORKFLOW_PATH, verify_macos_distribution_ingest,
)
from test_verified_iphone_release import fixture, zip_entry
from verified_iphone_release import REPOSITORY, REPOSITORY_ID, TEAM, RELEASE_ENVIRONMENT, ReleaseRejected, canonical, decode, sha256


def mac_fixture(payload_field=None, source_field=None):
    run, _, docs, _ = fixture()
    root = f"repos/{REPOSITORY}"
    run_path = f"{root}/actions/runs/{run}"
    info = decode(docs[run_path])
    info["path"] = MAC_WORKFLOW_PATH
    docs[run_path] = canonical(info)
    for suffix in ("", "/deployment-branch-policies"):
        entry = decode(docs[f"{root}/environments/{RELEASE_ENVIRONMENT}{suffix}"])
        if not suffix:
            entry["name"] = MAC_RELEASE_ENVIRONMENT
        docs[f"{root}/environments/{MAC_RELEASE_ENVIRONMENT}{suffix}"] = canonical(entry)
    payload = {
        "schema_version": 1, "kind": "ordinary_mac_alert_signed_distribution_v1", "candidate_sha": "b" * 40,
        "signed_bundle_id": "dev.djconnect.mac", "signed_team_id": TEAM, "signed_bundle_build": "40677",
        "signed_executable_sha256": "c" * 64, "signed_artifact_sha256": "d" * 64,
        "distribution": "development", "apns_environment": "sandbox", "aps_environment_entitlement": "development",
        "app_attest_environment_entitlement": "development", "mac_app_attest_opt_in": "CDhash",
        **(payload_field or {}),
    }
    source = {
        "repository": REPOSITORY, "run_id": str(run), "run_attempt": str(info["run_attempt"]),
        "relay_source_sha": info["head_sha"], "manifest_id": "release-apple-internal-4.1.1-40677-push",
        "unsigned_artifact_id": "441", "unsigned_artifact_sha256": "a" * 64,
        **(source_field or {}),
    }
    wrapper = {"payload": payload, "source": source, "signed_environment_receipt_sha256": sha256(canonical(payload))}
    content = zip_entry(f"{MAC_ARTIFACT}-{run}-{info['run_attempt']}.json", wrapper)
    producer = {"id": run, "head_sha": info["head_sha"], "repository_id": REPOSITORY_ID,
                "head_repository_id": REPOSITORY_ID, "head_branch": "main"}
    docs[f"{root}/actions/artifacts/999/zip"] = content
    docs[f"{root}/actions/artifacts/441"] = canonical({
        "id": 441, "digest": "sha256:" + "a" * 64,
        "workflow_run": {**producer, "head_sha": "b" * 40},
    })
    docs[f"{run_path}/artifacts?per_page=100"] = canonical({"total_count": 1, "artifacts": [{
        "name": MAC_ARTIFACT, "id": 999, "digest": "sha256:" + sha256(content), "expired": False,
        "size_in_bytes": len(content), "workflow_run": producer,
    }]})
    return run, docs


class MacDistributionTests(unittest.TestCase):
    def test_existing_protected_catch_up_indexes_only_exact_native_host_artifact(self):
        run, docs = mac_fixture()
        root = f"repos/{REPOSITORY}"
        listing = decode(docs[f"{root}/actions/runs/{run}"])

        def github(path):
            if "/actions/workflows/" in path:
                match = urlsplit(path).path.rsplit("/", 2)[-2]
                return canonical({"workflow_runs": [listing] if match == "apple-secure-distribution-relay.yml" else []})
            return docs[path]

        schemas = Path(__file__).resolve().parents[2] / "migrations"
        with sqlite3.connect(":memory:") as db:
            db.row_factory = sqlite3.Row
            db.executescript((schemas / "0037_ordinary_macos_alert_distributions.sql").read_text())

            def query(sql, params):
                return [dict(row) for row in db.execute(sql, params).fetchall()]

            self.assertEqual(catch_up_ordinary_distributions(github, query, include_mac=True), {
                "retained": 1, "already_retained": 0, "not_published": 0, "rejected": 0,
            })
            db.execute("UPDATE ordinary_macos_alert_distributions SET retired=1")
            docs.clear()
            self.assertEqual(catch_up_ordinary_distributions(github, query, include_mac=True)["already_retained"], 1)
            row = db.execute("SELECT build,retired,intake_provenance_json FROM ordinary_macos_alert_distributions").fetchone()
            self.assertEqual((row["build"], row["retired"]), ("40677", 1))
            self.assertEqual(decode(row["intake_provenance_json"].encode())["evidence_artifact_id"], "999")

    def test_rejects_wrong_host_bundle_realm_opt_in_and_tampered_provenance(self):
        for changed in ({"apns_environment": "production"}, {"mac_app_attest_opt_in": "allow"},
                        {"signed_bundle_id": "dev.djconnect.mac.track-insight-widget"}, {"candidate_sha": "a" * 40}):
            with self.subTest(changed=changed), self.assertRaises(ReleaseRejected):
                run, docs = mac_fixture(payload_field=changed)
                verify_macos_distribution_ingest(run, docs.__getitem__)
        for changed in ({"run_attempt": "1"}, {"repository": "pcvantol/djconnect-app"},
                        {"manifest_id": "arbitrary-scope"}, {"unsigned_artifact_sha256": "b" * 64}):
            with self.subTest(changed=changed), self.assertRaises(ReleaseRejected):
                run, docs = mac_fixture(source_field=changed)
                verify_macos_distribution_ingest(run, docs.__getitem__)
        for target in ("artifact", "environment"):
            with self.subTest(target=target), self.assertRaises(ReleaseRejected):
                run, docs = mac_fixture()
                root = f"repos/{REPOSITORY}"
                if target == "artifact":
                    docs[f"{root}/actions/artifacts/999/zip"] += b"tampered"
                else:
                    docs[f"{root}/environments/{MAC_RELEASE_ENVIRONMENT}/deployment-branch-policies"] = canonical({
                        "total_count": 1, "branch_policies": [{"name": "unprotected", "type": "branch"}],
                    })
                verify_macos_distribution_ingest(run, docs.__getitem__)


if __name__ == "__main__":
    unittest.main()

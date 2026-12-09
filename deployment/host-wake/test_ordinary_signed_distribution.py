"""Synthetic protected runner and actual SQLite catalog qualification."""

import sqlite3
import unittest
from pathlib import Path

from ordinary_signed_distribution import (
    ARTIFACT, TESTFLIGHT_ENVIRONMENT, TESTFLIGHT_WORKFLOW_PATH, verify_ordinary_distribution_ingest,
)
from test_verified_iphone_release import fixture, zip_entry
from verified_iphone_release import BUNDLE, REPOSITORY, REPOSITORY_ID, RELEASE_ENVIRONMENT, TEAM, ReleaseRejected, canonical, decode, sha256


def distribution_fixture(*, testflight=False, overrides=None, mini=False):
    run, _, docs, _ = fixture(mini=mini)
    root = f"repos/{REPOSITORY}"
    run_path = f"{root}/actions/runs/{run}"
    info = decode(docs[run_path])
    if testflight:
        info["path"] = TESTFLIGHT_WORKFLOW_PATH
        docs[run_path] = canonical(info)
        for suffix in ("", "/deployment-branch-policies"):
            record = decode(docs[f"{root}/environments/{RELEASE_ENVIRONMENT}{suffix}"])
            if not suffix:
                record["name"] = TESTFLIGHT_ENVIRONMENT
            docs[f"{root}/environments/{TESTFLIGHT_ENVIRONMENT}{suffix}"] = canonical(record)
    payload = {
        "schema_version": 1, "kind": "ordinary_host_wake_signed_distribution_v1", "repository": REPOSITORY,
        "run_id": str(run), "run_attempt": str(info["run_attempt"]), "relay_source_sha": info["head_sha"],
        "candidate_sha": "b" * 40, "distribution": "testflight" if testflight else "development",
        "signed_bundle_id": BUNDLE, "signed_team_id": TEAM, "signed_bundle_build": "40677",
        "signed_executable_sha256": "c" * 64, "signed_artifact_sha256": "d" * 64,
        "signed_artifact_digest_format": "sha256-ipa-v1" if testflight else "djconnect-signed-app-tree-v1",
        "aps_environment_entitlement": "production" if testflight else "development",
        "app_attest_environment_entitlement": "production" if testflight else "development", "device_families": [1, 2],
        **(overrides or {}),
    }
    wrapper = {"payload": payload, "signed_environment_receipt_sha256": sha256(canonical(payload))}
    zip_bytes = zip_entry(f"{ARTIFACT}-{run}-{info['run_attempt']}.json", wrapper)
    docs[f"{root}/actions/artifacts/999/zip"] = zip_bytes
    docs[f"{run_path}/artifacts?per_page=100"] = canonical({"total_count": 1, "artifacts": [{
        "name": ARTIFACT, "id": 999, "digest": "sha256:" + sha256(zip_bytes), "expired": False,
        "size_in_bytes": len(zip_bytes), "workflow_run": {"id": run, "head_sha": info["head_sha"],
            "repository_id": REPOSITORY_ID, "head_repository_id": REPOSITORY_ID, "head_branch": "main"},
    }]})
    return run, docs


class OrdinarySignedDistributionTests(unittest.TestCase):
    def test_persists_mobile_distribution_proof_without_a_physical_target_or_artifact_reread(self):
        schema = Path(__file__).resolve().parents[2] / "migrations/0026_ordinary_host_wake_distributions.sql"
        for options, environment in (({}, "sandbox"), ({"mini": True}, "sandbox"), ({"testflight": True}, "production")):
            with self.subTest(options=options), sqlite3.connect(":memory:") as db:
                db.executescript(schema.read_text())
                run, docs = distribution_fixture(**options)
                write = verify_ordinary_distribution_ingest(run, docs.__getitem__)
                docs.clear()
                first = db.execute(write.sql, write.parameters).fetchone()
                self.assertEqual(first, (str(run), "2"))
                self.assertEqual(db.execute(write.sql, write.parameters).fetchone(), first)
                self.assertEqual(db.execute("SELECT build,apns_environment,ios,ipados FROM ordinary_host_wake_distributions").fetchall(),
                                 [("40677", environment, 1, 1)])

    def test_optional_activity_scope_retains_exact_protected_receipt_only(self):
        field = "activitykit_update_scope"
        expected = "neutral_existing_activity_v1"
        for testflight in (False, True):
            with self.subTest(testflight=testflight):
                run, docs = distribution_fixture(testflight=testflight, overrides={field: expected})
                write = verify_ordinary_distribution_ingest(run, docs.__getitem__)
                self.assertEqual(decode(write.parameters[10].encode("ascii"))[field], expected)
        for value in (None, True, "", "start", ["neutral_existing_activity_v1"]):
            with self.subTest(value=value), self.assertRaisesRegex(ReleaseRejected, "distribution_activitykit_scope_mismatch"):
                run, docs = distribution_fixture(overrides={field: value})
                verify_ordinary_distribution_ingest(run, docs.__getitem__)

    def test_private_and_neutral_scopes_are_independently_signed(self):
        neutral = {"activitykit_update_scope": "neutral_existing_activity_v1"}
        direct = {"activitykit_playback_update_scope": "private_existing_activity_playback_v1"}
        for platform in (False, True):
            for signed in (neutral, direct, neutral | direct):
                run, docs = distribution_fixture(testflight=platform, overrides=signed)
                write = verify_ordinary_distribution_ingest(run, docs.__getitem__)
                receipt = decode(write.parameters[10].encode("ascii"))
                for key in neutral | direct:
                    self.assertEqual(receipt.get(key), signed.get(key))
        for bad in ({"activitykit_update_scope": direct["activitykit_playback_update_scope"]},
                    {"activitykit_playback_update_scope": neutral["activitykit_update_scope"]},
                    {"activitykit_playback_update_scope": list(direct.values())}):
            run, docs = distribution_fixture(overrides=neutral | direct | bad)
            with self.assertRaisesRegex(ReleaseRejected, "distribution_activitykit_scope_mismatch"):
                verify_ordinary_distribution_ingest(run, docs.__getitem__)

    def test_fails_closed_for_wrong_entitlement_team_workflow_source_or_device_family(self):
        for changes in ({"aps_environment_entitlement": "development"}, {"signed_team_id": "ABCDEFGHIJ"},
                        {"relay_source_sha": "f" * 40}, {"device_families": [1, 1]}, {"device_families": [True, 2]}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ReleaseRejected, "distribution_receipt_scope_mismatch"):
                run, docs = distribution_fixture(testflight=True, overrides=changes)
                verify_ordinary_distribution_ingest(run, docs.__getitem__)


if __name__ == "__main__":
    unittest.main()

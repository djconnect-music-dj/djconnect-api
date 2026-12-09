"""Synthetic protected Mac sign-only artifact, with real SQLite intake."""

import copy
import sqlite3
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from ingest_ordinary_distributions import catch_up_ordinary_distributions
from ordinary_macos_signed_distribution import (
    MAC_ARTIFACT, MAC_MANIFEST_ID, MAC_MANIFEST_PATH, MAC_RELEASE_ENVIRONMENT, MAC_WORKFLOW_PATH,
    read_core_manifest, verify_macos_distribution_ingest,
    PROFILED_MAC_ATTESTATION, PROFILED_MAC_MANIFEST_ID, PROFILED_MAC_SOURCE,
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
        "signed_bundle_id": "dev.djconnect.mac", "signed_team_id": TEAM, "signed_bundle_build": "40587",
        "signed_executable_sha256": "c" * 64, "signed_artifact_sha256": "d" * 64,
        "distribution": "development", "apns_environment": "sandbox", "aps_environment_entitlement": "development",
        "app_attest_environment_entitlement": "development", "mac_app_attest_opt_in": "CDhash",
        **(payload_field or {}),
    }
    source = {
        "repository": REPOSITORY, "run_id": str(run), "run_attempt": str(info["run_attempt"]),
        "relay_source_sha": info["head_sha"], "manifest_id": MAC_MANIFEST_ID,
        "unsigned_artifact_id": "441", "unsigned_artifact_sha256": "a" * 64,
        **(source_field or {}),
    }
    wrapper = {"payload": payload, "source": source, "signed_environment_receipt_sha256": sha256(canonical(payload))}
    content = zip_entry(f"{MAC_ARTIFACT}-{run}-{info['run_attempt']}.json", wrapper)
    producer = {"id": run, "head_sha": info["head_sha"], "repository_id": REPOSITORY_ID,
                "head_repository_id": REPOSITORY_ID, "head_branch": "main"}
    docs[f"{root}/actions/artifacts/999/zip"] = content
    docs[f"{run_path}/artifacts?per_page=100"] = canonical({"total_count": 1, "artifacts": [{
        "name": MAC_ARTIFACT, "id": 999, "digest": "sha256:" + sha256(content), "expired": False,
        "size_in_bytes": len(content), "workflow_run": producer,
    }]})
    return run, docs


def core_manifest():
    return {
        "schema_version": 1, "kind": "platform_release_operational_manifest",
        "status": "APPROVED_DEPLOYMENT_DISPATCH_PENDING", "manifest_id": MAC_MANIFEST_ID,
        "release_profile": "INTERNAL_RELEASE", "platform_version": "4.1", "release_version": "4.1.19",
        "approval": {"state": "APPROVED"},
        "repositories": [{"repository": REPOSITORY, "source_sha": "b" * 40, "version": "4.1.19", "build_number": "40587"}],
        "artifact_bindings": [{
            "target": "apple_private_device", "target_device": "macmini", "artifact_id": "441",
            "github_release_asset_id": 441, "github_repository_id": 1444773078, "artifact_sha256": "a" * 64,
            "signing": "local_developer_provisioning_required", "paired_watch_validation": "disabled",
        }],
        "deployment_constraints": {"dispatch_now": ["macmini", "macbook"]},
    }


class MacDistributionTests(unittest.TestCase):
    def test_only_exact_profiled_40589_mac_mini_family_enters_the_catalog(self):
        manifest = core_manifest()
        manifest.update(manifest_id=PROFILED_MAC_MANIFEST_ID, release_version="4.1.21")
        manifest["repositories"][0].update(source_sha=PROFILED_MAC_SOURCE, version="4.1.21", build_number="40589")
        manifest["deployment_constraints"] = {"dispatch_now": [], "signing_receipt_only": ["macmini"]}
        profiled = dict(schema_version=2, kind="ordinary_mac_alert_signed_distribution_v2",
                        candidate_sha=PROFILED_MAC_SOURCE, signed_bundle_build="40589",
                        attestation_profile=PROFILED_MAC_ATTESTATION, app_attest_environment_entitlement=None)
        source = {"manifest_id": PROFILED_MAC_MANIFEST_ID}
        def verify(change=None, selected=None):
            run, documents = mac_fixture({**profiled, **(change or {})}, source)
            def read(identity):
                self.assertEqual(identity, PROFILED_MAC_MANIFEST_ID)
                return selected if selected is not None else manifest
            return verify_macos_distribution_ingest(run, documents.__getitem__, read)
        approved = verify()
        self.assertEqual(approved.parameters[3], "40589")
        self.assertIsNone(decode(approved.parameters[4].encode())["app_attest_environment_entitlement"])
        for change in ({"apns_environment": "production"}, {"app_attest_environment_entitlement": "development"},
                       {"attestation_profile": "unknown"}, {"kind": "ordinary_mac_alert_signed_distribution_v1"},
                       {"schema_version": 1}, {"signed_bundle_build": "40587"}, {"candidate_sha": "f" * 40},
                       {"unexpected": True}):
            with self.subTest(change=change), self.assertRaises(ReleaseRejected):
                verify(change)
        wrong = copy.deepcopy(manifest)
        wrong["artifact_bindings"][0]["target_device"] = "macbook"
        wrong["deployment_constraints"]["signing_receipt_only"] = ["macbook"]
        with self.assertRaises(ReleaseRejected):
            verify(selected=wrong)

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

            self.assertEqual(catch_up_ordinary_distributions(github, query, include_mac=True, read_mac_manifest=core_manifest), {
                "retained": 1, "already_retained": 0, "not_published": 0, "rejected": 0,
            })
            db.execute("UPDATE ordinary_macos_alert_distributions SET retired=1")
            docs.clear()
            self.assertEqual(catch_up_ordinary_distributions(github, query, include_mac=True, read_mac_manifest=core_manifest)["already_retained"], 1)
            row = db.execute("SELECT build,retired,intake_provenance_json FROM ordinary_macos_alert_distributions").fetchone()
            self.assertEqual((row["build"], row["retired"]), ("40587", 1))
            self.assertEqual(decode(row["intake_provenance_json"].encode())["evidence_artifact_id"], "999")

    def test_rejects_wrong_host_bundle_realm_opt_in_and_tampered_provenance(self):
        for changed in ({"apns_environment": "production"}, {"mac_app_attest_opt_in": "allow"},
                        {"signed_bundle_id": "dev.djconnect.mac.track-insight-widget"}, {"candidate_sha": "a" * 40}):
            with self.subTest(changed=changed), self.assertRaises(ReleaseRejected):
                run, docs = mac_fixture(payload_field=changed)
                verify_macos_distribution_ingest(run, docs.__getitem__, core_manifest)
        for changed in ({"run_attempt": "1"}, {"repository": "pcvantol/djconnect-app"},
                        {"manifest_id": "arbitrary-scope"}, {"unsigned_artifact_sha256": "b" * 64}):
            with self.subTest(changed=changed), self.assertRaises(ReleaseRejected):
                run, docs = mac_fixture(source_field=changed)
                verify_macos_distribution_ingest(run, docs.__getitem__, core_manifest)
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
                verify_macos_distribution_ingest(run, docs.__getitem__, core_manifest)


    def test_release_asset_is_verified_by_canonical_manifest_not_actions_lookup(self):
        run, docs = mac_fixture()
        paths = []

        def github(path):
            paths.append(path)
            return docs[path]

        write = verify_macos_distribution_ingest(run, github, core_manifest)
        provenance = decode(write.parameters[-1].encode())
        self.assertEqual(provenance["unsigned_release_repository_id"], 1444773078)
        self.assertEqual(provenance["target_device"], "macmini")
        self.assertEqual(provenance["core_manifest_sha256"], sha256(canonical(core_manifest())))
        self.assertFalse(any(path.endswith("/actions/artifacts/441") for path in paths))
        self.assertTrue(any(path.endswith("/actions/artifacts/999/zip") for path in paths))

        for section, fields in (
            ("approval", {"state": "PENDING"}),
            ("repositories", {"source_sha": "f" * 40, "version": "4.1.20", "build_number": "40588"}),
            ("artifact_bindings", {"artifact_sha256": "f" * 64, "target_device": "iphone", "target": "site",
                                  "github_repository_id": 1264041589, "github_release_asset_id": 442,
                                  "artifact_id": "442", "paired_watch_validation": "required"}),
            ("deployment_constraints", {"dispatch_now": ["macbook"]}),
        ):
            for field, value in fields.items():
                with self.subTest(section=section, field=field), self.assertRaises(ReleaseRejected):
                    bad = core_manifest()
                    bucket = bad[section][0] if isinstance(bad[section], list) else bad[section]
                    bucket[field] = value
                    verify_macos_distribution_ingest(run, github, lambda: bad)
        duplicate = core_manifest()
        duplicate["artifact_bindings"].append(copy.deepcopy(duplicate["artifact_bindings"][0]))
        with self.assertRaisesRegex(ReleaseRejected, "manifest_asset_ambiguous"):
            verify_macos_distribution_ingest(run, github, lambda: duplicate)

        sign_only = core_manifest()
        sign_only["deployment_constraints"] = {"signing_receipt_only": ["macmini"]}
        self.assertEqual(verify_macos_distribution_ingest(run, github, lambda: sign_only).parameters[:4], write.parameters[:4])


    def test_manifest_reader_uses_fixed_public_repo_id_and_main_path_without_authentication(self):
        class Reader:
            def __init__(self, identity):
                self.identity = identity
                self.reads = []

            def open(self, request, timeout):
                self.reads.append((request.full_url, request.has_header("Authorization"), timeout))
                return BytesIO(canonical(self.identity if len(self.reads) == 1 else core_manifest()))

        good = {"id": 1258575431, "full_name": "djconnect-music-dj/djconnect", "default_branch": "main"}
        reader = Reader(good)
        with patch("ordinary_macos_signed_distribution.build_opener", return_value=reader):
            self.assertEqual(read_core_manifest(), core_manifest())
        self.assertEqual(reader.reads, [
            ("https://api.github.com/repositories/1258575431", False, 15),
            (f"https://raw.githubusercontent.com/djconnect-music-dj/djconnect/main/{MAC_MANIFEST_PATH}", False, 15),
        ])
        reader = Reader({**good, "id": 1264041589})
        with patch("ordinary_macos_signed_distribution.build_opener", return_value=reader):
            with self.assertRaisesRegex(ReleaseRejected, "canonical_mac_manifest_repository_mismatch"):
                read_core_manifest()
        self.assertEqual(len(reader.reads), 1)


if __name__ == "__main__":
    unittest.main()

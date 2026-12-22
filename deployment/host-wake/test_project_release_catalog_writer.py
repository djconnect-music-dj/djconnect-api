import sqlite3
import unittest
from dataclasses import replace
from pathlib import Path
from time import time_ns

from project_release_actions_evidence import MAC_WIDGET_PROFILES
from project_release_catalog_writer import ApprovedProjectReleaseIntake, ingest_exact_project_release
import test_project_release_controller_authority as controller_fixture
from verified_iphone_release import REPOSITORY_ID, ReleaseRejected, canonical, sha256


class ProjectReleaseCatalogWriter(unittest.TestCase):
    def setUp(self):
        controller = controller_fixture.ProjectReleaseControllerAuthority()
        controller.setUp()
        self.fixture = controller.fixture
        self.approved = ApprovedProjectReleaseIntake(
            replace(controller.approved, release_policy=replace(self.fixture.pin, profiles=MAC_WIDGET_PROFILES)), "9" * 64)
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript((Path(__file__).resolve().parents[2] /
                               "migrations/0040_apple_project_push_release_catalog.sql").read_text())
        self.queries = []
        self.package()

    def package(self, *, build="91827364", widget_fields=None, report_fields=None):
        self.fixture.descriptor = self.fixture.mac(build=build)
        self.widget = self.fixture.descriptor | {
            "profile": "macos_widget_internal", "roles": ["widgetkit"],
            "extension_bundle_id": "dev.djconnect.mac.track-insight-widget",
            "extension_executable_sha256": "6" * 64,
        } | (widget_fields or {})
        self.fixture.package(update=report_fields, extra_descriptors=(self.widget,))

    def query(self, statement, params):
        self.queries.append((statement, params))
        return [dict(row) for row in self.db.execute(statement, [str(value) for value in params])]

    def ingest(self, *, attempt=2):
        return ingest_exact_project_release(self.approved, 79, attempt, read=self.fixture.read, query=self.query)

    def test_full_mac_code_directory_is_bound_to_the_widget_descriptor(self):
        digest = "a1" * 32
        self.package(widget_fields={"mac_cdhash_sha256": digest})
        digests = self.ingest()
        rows = list(self.db.execute("SELECT * FROM apple_project_push_releases ORDER BY profile"))
        self.assertNotIn("mac_cdhash_sha256", rows[0]["descriptor"])
        self.assertEqual(rows[1]["descriptor"], canonical(self.widget).decode("ascii"))
        self.assertIn(sha256(canonical(self.widget)), digests)
        self.package(widget_fields={"mac_cdhash_sha256": "b" * 64})
        self.assert_denied(row_count=2)

    def test_bad_or_misplaced_code_directories_cannot_be_published(self):
        for bad in (None, 42, "a" * 40, "a" * 63, "A" * 64, "a" * 65, "g" * 64):
            self.package(widget_fields={"mac_cdhash_sha256": bad})
            self.assert_denied()
        self.package()
        self.fixture.descriptor["mac_cdhash_sha256"] = "a" * 64
        self.fixture.package(extra_descriptors=(self.widget,))
        self.assert_denied()
        self.assertEqual(self.queries, [])

    def test_exact_paired_family_provenance_matches_runtime_codec(self):
        digests = self.ingest()
        self.assertEqual(len(self.queries), 1)
        rows = list(self.db.execute("SELECT * FROM apple_project_push_releases ORDER BY profile"))
        self.assertEqual([row["profile"] for row in rows], ["macos_internal", "macos_widget_internal"])
        role_digest = self.fixture.provider[self.fixture.index]["artifacts"][0]["digest"][7:]
        for row, descriptor in zip(rows, (self.fixture.descriptor, self.widget), strict=True):
            raw = row["descriptor"]
            self.assertEqual(raw, canonical(descriptor).decode("ascii"))
            digest = sha256(raw.encode("ascii"))
            self.assertIn(digest, digests)
            self.assertEqual(row["family"], sha256(canonical([
                descriptor[key] for key in ("profile", "platform", "bundle_id", "build", "source_sha",
                                            "signed_artifact_sha256", "signed_executable_sha256")
            ] + [descriptor.get("extension_executable_sha256")])))
            self.assertEqual(row["provenance_digest"], sha256(canonical([
                REPOSITORY_ID, self.approved.controller.controller_path,
                self.approved.controller.release_policy.environment, "79", "2", "421", role_digest, digest])))
        self.assertEqual(self.ingest(), digests)
        self.package(build="73192077")
        self.assertEqual(len(self.ingest()), 2)
        self.assertEqual(self.count(), 4)

    def test_disabled_wrong_attempt_wrong_roles_and_weak_job_never_write(self):
        self.assert_denied(attempt=1)
        for changes in ({"apns_environment": "production"}, {"app_attest_environment": "development"},
                        {"build": "18273645"}, {"roles": ["ask_dj"]}, {"device": "macmini"},
                        {"expires_at_ms": time_ns() // 1_000_000 - 1}):
            self.package(widget_fields=changes)
            self.assert_denied()
        self.package(report_fields={"source_sha": "f" * 40})
        self.assert_denied()
        self.package()
        self.fixture.provider[self.fixture.jobs]["jobs"][0]["labels"] = ["foreign"]
        self.assert_denied()
        self.assertEqual(self.queries, [])
        self.fixture.requests.clear()
        self.approved = None
        self.assert_denied()
        self.assertEqual(self.fixture.requests, [])

    def test_one_retired_conflicting_or_corrupt_row_prevents_any_other_insert(self):
        for changed in ("retired=1", "family='competing'", "descriptor_digest='incorrect'",
                        "platform='wrong'"):
            with self.subTest(changed=changed):
                self.db.execute("DELETE FROM apple_project_push_releases")
                self.ingest()
                self.db.execute("DELETE FROM apple_project_push_releases WHERE profile='macos_internal'")
                self.db.execute(f"UPDATE apple_project_push_releases SET {changed}")
                self.assert_denied(row_count=1)
                self.assertEqual(self.db.execute("SELECT count(*) FROM apple_project_push_releases WHERE profile='macos_internal'").fetchone()[0], 0)

    def test_authority_revoked_after_artifact_verification_still_cannot_write(self):
        def revoked_query(statement, params):
            self.db.execute("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)", [self.approved.authority])
            return self.query(statement, params)
        with self.assertRaisesRegex(ReleaseRejected, "project_release_catalog_batch_not_retained"):
            ingest_exact_project_release(self.approved, 79, 2, read=self.fixture.read, query=revoked_query)
        self.assertEqual(self.count(), 0)

    def test_single_statement_rollback_on_storage_failure(self):
        self.db.executescript("""
        CREATE TRIGGER reject_widget BEFORE INSERT ON apple_project_push_releases
        WHEN NEW.profile='macos_widget_internal' BEGIN SELECT RAISE(ABORT,'injected error'); END;
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.ingest()
        self.assertEqual(self.count(), 0)

    def assert_denied(self, *, attempt=2, row_count=0):
        with self.assertRaises(ReleaseRejected):
            self.ingest(attempt=attempt)
        self.assertEqual(self.count(), row_count)

    def count(self):
        return self.db.execute("SELECT count(*) FROM apple_project_push_releases").fetchone()[0]

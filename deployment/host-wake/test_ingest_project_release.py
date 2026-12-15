from dataclasses import asdict, replace
import unittest

from ingest_project_release import load_approved_scope, publish_attempt
from project_release_actions_evidence import INTERNAL_WATCH_STACK_PROFILES
import test_project_release_catalog_writer as writer_fixture
from verified_iphone_release import ReleaseRejected, canonical, sha256


class ProtectedProjectPublication(unittest.TestCase):
    def setUp(self):
        self.fixture = writer_fixture.ProjectReleaseCatalogWriter()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def publish(self, *, attempt=2, query=None):
        f = self.fixture
        return publish_attempt(f.approved, 79, attempt, read=f.fixture.read, query=query or f.query)

    def test_scope_is_chosen_only_from_the_digest_pinned_registry(self):
        mac = self.fixture.approved
        paired = replace(mac, controller=replace(mac.controller, release_policy=replace(
            mac.controller.release_policy, profiles=INTERNAL_WATCH_STACK_PROFILES)))
        raw = canonical({"version": 1, "scopes": {"mac": asdict(mac), "paired-watch": asdict(paired)}})
        self.assertEqual(load_approved_scope(raw, sha256(raw), "mac", mac.authority), mac)
        self.assertEqual(load_approved_scope(raw, sha256(raw), "paired-watch", mac.authority), paired)
        for arguments in [(raw + b" ", sha256(raw), "mac", mac.authority),
                          (raw, sha256(raw), "mobile", mac.authority),
                          (raw, sha256(raw), "mac", "2" * 64)]:
            with self.assertRaises(ReleaseRejected):
                load_approved_scope(*arguments)
        wrong = canonical({"version": 1, "scopes": {"mobile": asdict(mac)}})
        with self.assertRaisesRegex(ReleaseRejected, "project_release_catalog_scope_policy_mismatch"):
            load_approved_scope(wrong, sha256(wrong), "mobile", mac.authority)
        self.assertEqual(self.fixture.queries, [])

    def test_reads_back_both_live_rows_after_atomic_insert(self):
        self.assertEqual(len(self.publish()), 2)
        self.assertEqual(len(self.fixture.queries), 2)
        self.assertEqual(self.fixture.count(), 2)

    def test_denies_unqualified_attempt_before_d1(self):
        with self.assertRaises(ReleaseRejected):
            self.publish(attempt=1)
        self.assertEqual(self.fixture.queries, [])

    def test_revocation_between_write_and_readback_denies_publication(self):
        f = self.fixture

        def query(statement, params):
            if len(f.queries) == 1:
                f.db.execute("INSERT INTO apple_project_push_release_revoked_authorities VALUES (?)",
                             [f.approved.authority])
            return f.query(statement, params)

        with self.assertRaisesRegex(ReleaseRejected, "project_release_catalog_readback_mismatch"):
            self.publish(query=query)
        self.assertEqual(len(f.queries), 2)


if __name__ == "__main__":
    unittest.main()

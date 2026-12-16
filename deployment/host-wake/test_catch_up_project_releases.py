from dataclasses import replace
import unittest

from catch_up_project_releases import catch_up_project_releases
from project_release_actions_evidence import CONTROLLER_BRANCH, CONTROLLER_PATH, MOBILE_WIDGET_PROFILES
from project_release_catalog_writer import _WRITE
import test_project_release_catalog_writer as writer_fixture
from verified_iphone_release import REPOSITORY_ID, ReleaseRejected, canonical


class ScheduledProjectCatalog(unittest.TestCase):
    def setUp(self):
        self.writer = writer_fixture.ProjectReleaseCatalogWriter()
        self.writer.setUp()
        self.addCleanup(self.writer.doCleanups)
        self.mac = self.writer.approved
        self.row = {
            "id": 79,
            "run_attempt": 2,
            "path": CONTROLLER_PATH,
            "head_branch": CONTROLLER_BRANCH,
            "head_sha": self.mac.controller.controller_commit,
            "workflow_id": self.mac.controller.release_policy.workflow_id,
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_dispatch",
            "repository": {"id": REPOSITORY_ID},
            "head_repository": {"id": REPOSITORY_ID},
        }
        self.rows = [self.row]

    def read(self, path):
        if "/actions/workflows/" in path:
            return canonical({"workflow_runs": self.rows})
        return self.writer.fixture.read(path)

    def publish(self, scopes=None):
        return catch_up_project_releases(scopes or {"mac": self.mac}, read=self.read, query=self.writer.query)

    def test_selects_an_exact_scope_and_has_no_second_write(self):
        mobile = replace(self.mac, controller=replace(self.mac.controller, release_policy=replace(
            self.mac.controller.release_policy, profiles=MOBILE_WIDGET_PROFILES)))
        self.assertEqual(self.publish({"mobile": mobile, "mac": self.mac}),
                         {"retained": 1, "already_retained": 0, "unqualified": 0})
        self.assertEqual(self.publish(), {"retained": 0, "already_retained": 1, "unqualified": 0})
        self.assertEqual(self.writer.count(), 2)
        self.assertEqual(sum(stmt == _WRITE for stmt, _ in self.writer.queries), 1)

    def test_other_revision_and_invalid_index_do_not_reach_storage(self):
        self.rows = [self.row | {"head_sha": "e" * 40}]
        self.assertEqual(self.publish()["retained"], 0)
        self.rows = [self.row, self.row]
        with self.assertRaises(ReleaseRejected):
            self.publish()
        self.rows = [self.row | {"head_repository": {"id": 42}}]
        with self.assertRaises(ReleaseRejected):
            self.publish()
        self.assertEqual(self.writer.queries, [])

    def test_full_github_page_can_exceed_the_evidence_document_limit(self):
        metadata = {"head_commit": {"message": "a" * 13_500}}
        historical = [
            self.row | metadata | {"id": 80 + offset, "head_sha": "e" * 40}
            for offset in range(9)
        ]
        self.rows = [self.row | metadata, *historical]
        self.assertGreater(len(canonical({"workflow_runs": self.rows})), 131_072)

        def read(path):
            if path.endswith("&page=2"):
                return canonical({"workflow_runs": []})
            return self.read(path)

        self.assertEqual(
            catch_up_project_releases({"mac": self.mac}, read=read, query=self.writer.query),
            {"retained": 1, "already_retained": 0, "unqualified": 0},
        )

    def test_oversized_github_page_stops_before_storage(self):
        self.rows = [self.row | {"head_commit": {"message": "a" * 262_144}}]
        with self.assertRaisesRegex(ReleaseRejected, "invalid_document_size"):
            self.publish()
        self.assertEqual(self.writer.queries, [])

    def test_partial_readback_never_attempts_an_insert(self):
        self.publish()
        self.writer.db.execute("DELETE FROM apple_project_push_releases WHERE profile='macos_internal'")
        self.writer.queries.clear()
        with self.assertRaisesRegex(ReleaseRejected, "project_release_catalog_partial_readback"):
            self.publish()
        self.assertEqual(self.writer.count(), 1)
        self.assertFalse(any(stmt == _WRITE for stmt, _ in self.writer.queries))


if __name__ == "__main__":
    unittest.main()

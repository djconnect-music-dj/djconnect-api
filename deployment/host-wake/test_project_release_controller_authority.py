import unittest
from dataclasses import replace

from project_release_controller_authority import QualifiedControllerPolicy, monitored_project_release
import test_project_release_actions_evidence as fixtures
from verified_iphone_release import REPOSITORY, REPOSITORY_ID, ReleaseRejected


class ProjectReleaseControllerAuthority(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ProjectReleaseActionsEvidence()
        self.fixture.setUp()
        f = self.fixture
        run = f.provider[f.run]
        f.provider[f"{f.run}/attempts/2"] = run.copy()
        f.provider["installation/repositories?per_page=2"] = {
            "total_count": 1, "repositories": [{"id": REPOSITORY_ID, "full_name": REPOSITORY}],
        }
        f.provider[f.jobs]["jobs"][0].update(
            labels=["macos-fixture"],
            steps=[{"name": name, "status": "completed", "conclusion": "success"}
                   for name in ("Trusted import", "Sign and verify", "Publish redacted output")],
        )
        self.approved = QualifiedControllerPolicy(
            f.pin, "a" * 40, run["path"], (("actions/checkout", "7" * 40), ("apple-verifier", f.pin.verifier_revision)),
            ("macos-fixture",), ("Trusted import", "Sign and verify", "Publish redacted output"),
            True, True, True,
        )

    def inspect(self, policy):
        return monitored_project_release(policy, 79, 2, read=self.fixture.read)

    def test_pinned_immutable_controller_uses_existing_narrow_transport(self):
        self.assertEqual(self.inspect(self.approved)[:2], (423, 421))
        self.assertEqual(self.fixture.requests[0], "installation/repositories?per_page=2")
        self.assertIn(f"{self.fixture.run}/attempts/2", self.fixture.requests)
        self.assertNotIn("contents/", " ".join(self.fixture.requests))

    def test_disabled_or_unqualified_policy_never_reads_provider(self):
        for config in (None, replace(self.approved, reviewed_single_fresh_job=False),
                       replace(self.approved, reviewed_exclusive_redacted_writer=False),
                       replace(self.approved, reviewed_inert_candidate_artifact_only=False),
                       replace(self.approved, reviewed_tool_revisions=(("apple-verifier", "f" * 40),))):
            with self.assertRaisesRegex(ReleaseRejected, "unqualified_pinned_controller"):
                self.inspect(config)
        self.assertEqual(self.fixture.requests, [])

    def test_wrong_controller_attempt_steps_and_runner_do_not_read_artifacts(self):
        f = self.fixture
        attempt = f.provider[f"{f.run}/attempts/2"]
        altjob = f.provider[f.jobs]["jobs"][0]
        for doc, key, bad in (
            (f.provider[f.run], "head_sha", "b" * 40),
            (attempt, "referenced_workflows", [{"path": "foreign"}]),
            (attempt, "head_sha", "b" * 40),
            (attempt, "run_attempt", 1),
            (altjob, "labels", ["self-hosted", "macos-fixture"]),
            (altjob, "steps", [{"name": "Run candidate code", "status": "completed", "conclusion": "success"}]),
        ):
            with self.subTest(key=key):
                sentinel = object()
                previous = doc.get(key, sentinel)
                doc[key] = bad
                f.requests.clear()
                with self.assertRaises(ReleaseRejected):
                    self.inspect(self.approved)
                self.assertNotIn(f.index, f.requests)
                if previous is sentinel:
                    del doc[key]
                else:
                    doc[key] = previous

    def test_wrong_installation_scope_cannot_read_private_run(self):
        f = self.fixture
        f.provider["installation/repositories?per_page=2"]["total_count"] = 2
        with self.assertRaisesRegex(ReleaseRejected, "unqualified_apple_actions_reader_scope"):
            self.inspect(self.approved)
        self.assertEqual(f.requests, ["installation/repositories?per_page=2"])

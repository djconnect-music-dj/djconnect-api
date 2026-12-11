"""Authenticated-transport contract regression tests, no network or signer."""
import copy
from pathlib import Path
import unittest

from consume_watch_machine_production import BUILDER, FINAL, RELAY, RELAY_ID, Denied, canonical
from verify_integrated_builder_readback import verify_authoritative_inputs


S = "a"*40
T = "b"*40
W = "c"*40
PREFIX = f"/repos/{RELAY}"
BRANCH = f"{PREFIX}/branches/main"
COMMIT = f"{PREFIX}/git/commits/{S}"
BLOB = f"{PREFIX}/contents/{BUILDER}?ref={S}"
FINAL_RUN = f"{PREFIX}/actions/runs/10/attempts/2"
JOBS = FINAL_RUN + "/jobs?per_page=30"
BUILDER_RUN = f"{PREFIX}/actions/runs/11/attempts/1"
REPOSITORY = f"/repositories/{RELAY_ID}"


def run(run_id, attempt, path, status, conclusion):
    return {"id": run_id, "run_attempt": attempt, "path":path, "head_branch":"main", "head_sha":S,
            "event":"workflow_run", "status":status, "conclusion":conclusion,
            "head_repository":{"id":RELAY_ID}}


BASE = {
    REPOSITORY: {"id":RELAY_ID,"full_name":RELAY},
    BRANCH: {"protected":True,"commit":{"sha":S}},
    COMMIT: {"sha": S, "tree":{"sha":T}},
    BLOB: {"path":BUILDER,"type":"file","sha":W},
    FINAL_RUN: run(10,2,FINAL,"completed","success"),
    JOBS: {"total_count": 1, "jobs":[{"name":"reconcile / Reconcile release evidence",
          "head_sha":S,"run_id":10,"run_attempt":2,"status":"completed","conclusion":"success",
          "steps":[{"name":step,"status":"completed","conclusion":"success"} for step in (
              "Require exact policy snapshot revision", "Read back merge provenance and exact-SHA evidence",
              "Publish exact-main-SHA reconciliation status", "Upload immutable reconciliation evidence"
          )]}]},
    BUILDER_RUN: run(11,1,BUILDER,"in_progress",None),
}


class FreshReadbackTest(unittest.TestCase):
    def verify(self, rows, **change):
        def read(path):
            if path not in rows:
                raise Denied("readback_missing")
            return canonical(rows[path])
        return verify_authoritative_inputs(read, **(
            {"source":S,"tree":T,"workflow_blob":W, "final_id":"10","final_attempt":"2",
             "builder_id":"11","builder_attempt":"1"} | change))

    def test_exact_canonical_authenticated_run(self):
        self.assertIsNone(self.verify(BASE))

    def test_fork_branch_moved_tree_workflow_blob_fail(self):
        for path,fields in (
            (REPOSITORY, {"id":1}),
            (BRANCH, {"protected":False}),
            (BRANCH, {"commit":{"sha":"d"*40}}),
            (COMMIT, {"tree":{"sha":"d"*40}}),
            (BLOB, {"sha":"d"*40}),
        ):
            with self.subTest(path=path,fields=fields),self.assertRaises(Denied):
                rows=copy.deepcopy(BASE)
                rows[path].update(fields)
                self.verify(rows)

    def test_old_artifact_workflow_and_run_replays_fail(self):
        for path,fields in (
            (BUILDER_RUN, {"path":".github/workflows/api-release-artifact.yml"}),
            (BUILDER_RUN, {"path":".github/workflows/watch-machine-assembly-artifact.yml"}),
            (BUILDER_RUN, {"status":"completed","conclusion":"success"}),
            (BUILDER_RUN, {"run_attempt":2}),
            (BUILDER_RUN, {"head_repository":{"id":1}}),
            (FINAL_RUN, {"path":BUILDER}),
            (FINAL_RUN, {"head_sha":"d"*40}),
            (FINAL_RUN, {"run_attempt":1}),
            (FINAL_RUN, {"conclusion":"skipped"}),
        ):
            with self.subTest(path=path,fields=fields),self.assertRaises(Denied):
                rows=copy.deepcopy(BASE)
                rows[path].update(fields)
                self.verify(rows)

    def test_summary_success_does_not_replace_actual_final_qualification(self):
        for mutation in ("wrong_job", "skipped_step", "extra_job", "missing_job"):
            rows=copy.deepcopy(BASE)
            selected=rows[JOBS]["jobs"][0]
            if mutation == "wrong_job":
                selected["name"]="something claimed"
            elif mutation == "skipped_step":
                selected["steps"][1]["conclusion"]="skipped"
            elif mutation == "extra_job":
                rows[JOBS]["total_count"]=2
            else:
                del rows[JOBS]
            with self.subTest(mutation=mutation),self.assertRaises(Denied):
                self.verify(rows)

    def test_self_or_unbound_final_are_denied(self):
        for change in ({"final_id":"11"},{"final_attempt":"3"}, {"builder_id":"0"}):
            with self.subTest(change=change),self.assertRaises(Denied):
                self.verify(BASE,**change)

    def test_ci_candidate_upload_is_conditioned_on_external_proof_gate(self):
        workflow=(Path(__file__).resolve().parents[2]/BUILDER).read_text()
        compile_only, publish = workflow.split("      - id: closed", 1)
        smoke = 'node qualification/cross-runtime/check-compiled-closed.mjs "$PWD" "$output" "$GITHUB_WORKFLOW_SHA"'
        self.assertEqual(compile_only.count(smoke),1)
        self.assertLess(compile_only.index("compile-integrated-closed.mjs"),compile_only.index(smoke))
        self.assertLess(compile_only.index(smoke),compile_only.index("integrated-relay-compile-only-"))
        self.assertIn("integrated-relay-compile-only-",compile_only)
        self.assertIn("/local-compile-measurement.json",compile_only)
        self.assertNotIn("integrated-relay-production-",compile_only)
        self.assertNotIn("integrated-relay-release.tar.gz",compile_only)
        self.assertIn("publish_integrated_closed.py",publish)
        self.assertIn('test ! -e "$closed" && test ! -L "$closed"',publish)
        self.assertIn("CLOSED_JOINT_QUALIFICATION_NOT_BOUND)",publish)
        self.assertIn("CLOSED_JOINT_QUALIFICATION_BOUND)",publish)
        self.assertEqual(publish.count('echo "eligible=true"'),1)
        self.assertIn("if: steps.closed.outputs.eligible == 'true'",publish)
        self.assertEqual(publish.count("integrated-relay-production-"),1)
        self.assertNotIn("secrets.",workflow)
        self.assertNotIn("id-token:",workflow)


if __name__ == "__main__":
    unittest.main()

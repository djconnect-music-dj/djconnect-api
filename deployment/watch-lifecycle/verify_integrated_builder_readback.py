"""Read-only authenticated checkout/Final verification for the compile-only job."""
from argparse import ArgumentParser
import os
import subprocess

from consume_watch_machine_production import (
    BUILDER, COMMIT, DECIMAL, FINAL, RELAY, RELAY_ID, Denied,
    authenticated_gh, check_repository, check_run, exact_locator, need, parsed,
)


def verify_authoritative_inputs(gh, *, source, tree, workflow_blob, final_id,
                                final_attempt, builder_id, builder_attempt):
    for value in (source, tree, workflow_blob):
        exact_locator(value, COMMIT, "invalid_fresh_compile_git_identity")
    for value in (final_id, final_attempt, builder_id, builder_attempt):
        exact_locator(value, DECIMAL, "invalid_fresh_compile_run_identity")
    need(final_id != builder_id, "compiler_must_not_be_final")
    check_repository(gh, RELAY, RELAY_ID)
    branch = parsed(gh, f"/repos/{RELAY}/branches/main")
    need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha") == source,
         "fresh_compile_source_not_current_protected_main")
    commit = parsed(gh, f"/repos/{RELAY}/git/commits/{source}")
    need(commit.get("sha") == source and (commit.get("tree") or {}).get("sha") == tree,
         "fresh_compile_git_tree_mismatch")
    workflow = parsed(gh, f"/repos/{RELAY}/contents/{BUILDER}?ref={source}")
    need(workflow.get("path") == BUILDER and workflow.get("type") == "file" and workflow.get("sha") == workflow_blob,
         "fresh_compile_workflow_blob_mismatch")
    check_run(gh, final_id, final_attempt, path=FINAL, sha=source, event="workflow_run")
    final_jobs = parsed(gh, f"/repos/{RELAY}/actions/runs/{final_id}/attempts/{final_attempt}/jobs?per_page=30")
    jobs = final_jobs.get("jobs")
    need(final_jobs.get("total_count") == 1 and type(jobs) is list and len(jobs) == 1,
         "fresh_compile_final_qualification_job_unavailable")
    job = jobs[0]
    need(job.get("name") == "reconcile / Reconcile release evidence" and job.get("head_sha") == source
         and job.get("run_id") == int(final_id) and job.get("run_attempt") == int(final_attempt)
         and job.get("status") == "completed" and job.get("conclusion") == "success",
         "fresh_compile_final_qualification_job_unavailable")
    steps = job.get("steps")
    required = ("Require exact policy snapshot revision", "Read back merge provenance and exact-SHA evidence",
                "Publish exact-main-SHA reconciliation status", "Upload immutable reconciliation evidence")
    need(type(steps) is list and all(
        [row.get("conclusion") for row in steps if row.get("name") == name and row.get("status") == "completed"]
        == ["success"] for name in required), "fresh_compile_final_qualification_steps_unavailable")
    builder = parsed(gh, f"/repos/{RELAY}/actions/runs/{builder_id}/attempts/{builder_attempt}")
    need(builder.get("id") == int(builder_id) and builder.get("run_attempt") == int(builder_attempt)
         and builder.get("path") == BUILDER and builder.get("head_branch") == "main"
         and builder.get("head_sha") == source and builder.get("event") == "workflow_run"
         and builder.get("status") == "in_progress" and builder.get("conclusion") is None
         and (builder.get("head_repository") or {}).get("id") == RELAY_ID, "fresh_compile_current_run_mismatch")


def git(*args):
    env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
    return subprocess.check_output(["git", *args], env=env, encoding="ascii", timeout=10).strip()


def main():
    parser = ArgumentParser()
    for arg in ("source", "final-id", "final-attempt", "builder-id", "builder-attempt"):
        parser.add_argument("--"+arg, required=True)
    locators = vars(parser.parse_args())
    try:
        need(git("rev-parse","HEAD") == locators["source"] and
             not git("status","--porcelain","--untracked-files=normal"), "fresh_compile_dirty_checkout")
        verify_authoritative_inputs(authenticated_gh, tree=git("rev-parse","HEAD^{tree}"),
                                    workflow_blob=git("rev-parse", "HEAD:"+BUILDER), **locators)
    except (Denied, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n" if isinstance(error, Denied) else "fresh_compile_git_check_failed\n")


if __name__ == "__main__":
    main()

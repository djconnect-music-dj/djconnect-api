"""Protected Apple controller transport, disabled unless explicitly qualified.

This module trusts GitHub for its run/job coordinates, not uploader attribution.
Exclusive output and non-execution of candidate code are review findings about
a pinned controller commit and pinned tooling, not GitHub API claims.
"""
from dataclasses import dataclass

from project_release_actions_evidence import (
    CONTROLLER_BRANCH, CONTROLLER_PATH, CONTROLLER_SCOPES, SIGN_JOB, IndependentControllerProof,
    StableControllerPolicy, check_transport,
)
from verified_iphone_release import REPOSITORY, REPOSITORY_ID, decode, fits, project_release_github_read, require


@dataclass(frozen=True)
class QualifiedControllerPolicy:
    release_policy: StableControllerPolicy
    controller_commit: str
    controller_path: str
    reviewed_tool_revisions: tuple[tuple[str, str], ...]
    expected_runner_labels: tuple[str, ...]
    # Complete successful step-name ordering as reported by a qualified canary,
    # including provider-generated steps. Names corroborate, never authorize.
    expected_steps: tuple[str, ...]
    reviewed_single_fresh_job: bool
    reviewed_inert_candidate_artifact_only: bool
    reviewed_exclusive_redacted_writer: bool


def _validate(approved):
    require(type(approved) is QualifiedControllerPolicy
            and type(approved.release_policy) is StableControllerPolicy
            and type(approved.release_policy.workflow_id) is int and approved.release_policy.workflow_id > 0
            and approved.release_policy.profiles in CONTROLLER_SCOPES
            and type(approved.release_policy.private_activity_playback_reviewed) is bool
            and fits(approved.controller_commit, r"[a-f0-9]{40}")
            and approved.controller_path == CONTROLLER_PATH
            and fits(approved.release_policy.workflow_content_sha256, r"[a-f0-9]{64}")
            and fits(approved.release_policy.verifier_revision, r"[a-f0-9]{40}")
            and type(approved.reviewed_tool_revisions) is tuple and 1 <= len(approved.reviewed_tool_revisions) <= 24
            and all(type(pair) is tuple and len(pair) == 2 and fits(pair[0], r"[A-Za-z0-9_./-]{1,160}")
                    and fits(pair[1], r"[a-f0-9]{40}|sha256:[a-f0-9]{64}") for pair in approved.reviewed_tool_revisions)
            and tuple(sorted(dict(approved.reviewed_tool_revisions).items())) == approved.reviewed_tool_revisions
            and dict(approved.reviewed_tool_revisions).get("apple-verifier") == approved.release_policy.verifier_revision
            and type(approved.expected_runner_labels) is tuple and 1 <= len(approved.expected_runner_labels) <= 12
            and all(fits(label, r"[A-Za-z0-9_.-]{1,64}") for label in approved.expected_runner_labels)
            and tuple(sorted(set(approved.expected_runner_labels))) == approved.expected_runner_labels
            and type(approved.expected_steps) is tuple and 1 <= len(approved.expected_steps) <= 32
            and all(type(name) is str and 0 < len(name) <= 160 for name in approved.expected_steps)
            and len(set(approved.expected_steps)) == len(approved.expected_steps)
            and approved.reviewed_single_fresh_job is True
            and approved.reviewed_inert_candidate_artifact_only is True
            and approved.reviewed_exclusive_redacted_writer is True,
            "unqualified_pinned_controller")


def monitored_project_release(approved, run_id, attempt, *, read=project_release_github_read, writer_evidence=False):
    """Use only the existing narrowly scoped Actions/Environment reader.

    Trusted composition must supply a signed-off immutable controller policy.
    Passing None is always denied before any network call. There are no pins,
    env-variable activation path, workflow wiring or storage access here.
    """
    _validate(approved)
    p = approved.release_policy

    installation = decode(read("installation/repositories?per_page=2"))
    repos = installation.get("repositories")
    require(installation.get("total_count") == 1 and isinstance(repos, list) and len(repos) == 1
            and isinstance(repos[0], dict) and repos[0].get("id") == REPOSITORY_ID
            and repos[0].get("full_name") == REPOSITORY,
            "unqualified_apple_actions_reader_scope")

    def prove(run_id, attempt, peer_head, job_id):
        require(peer_head == approved.controller_commit, "unapproved_controller_commit")
        root = f"repos/{REPOSITORY}/actions/runs/{run_id}"
        # Attempt endpoint, not latest/inferred labels. Only the exact immutable
        # reviewed single-job controller may satisfy this no-new-key topology.
        run = decode(read(f"{root}/attempts/{attempt}"))
        require(run.get("id") == run_id and run.get("run_attempt") == attempt
                and run.get("head_sha") == approved.controller_commit and run.get("workflow_id") == p.workflow_id
                and run.get("path") in (approved.controller_path, f"{approved.controller_path}@{CONTROLLER_BRANCH}")
                and (run.get("repository") or {}).get("id") == REPOSITORY_ID
                and (run.get("head_repository") or {}).get("id") == REPOSITORY_ID
                and run.get("head_branch") == CONTROLLER_BRANCH and run.get("event") == "workflow_dispatch"
                and run.get("status") == "completed" and run.get("conclusion") == "success"
                and run.get("referenced_workflows", []) == [],
                "unapproved_controller_attempt")
        documents = decode(read(f"{root}/attempts/{attempt}/jobs?per_page=100"))
        jobs = documents.get("jobs")
        require(documents.get("total_count") == 1 and isinstance(jobs, list) and len(jobs) == 1
                and isinstance(jobs[0], dict), "unqualified_controller_job_topology")
        job = jobs[0]
        labels, steps = job.get("labels"), job.get("steps")
        require(job.get("id") == job_id and job.get("run_id") == run_id and job.get("run_attempt", attempt) == attempt
                and job.get("name") == SIGN_JOB and job.get("head_sha") == approved.controller_commit
                and job.get("status") == "completed" and job.get("conclusion") == "success"
                and isinstance(labels, list) and all(type(label) is str for label in labels)
                and tuple(sorted(labels)) == approved.expected_runner_labels
                and isinstance(steps, list) and len(steps) == len(approved.expected_steps),
                "unqualified_controller_job_topology")
        for observed, expected in zip(steps, approved.expected_steps, strict=True):
            require(isinstance(observed, dict) and observed.get("name") == expected
                    and observed.get("status") == "completed" and observed.get("conclusion") == "success",
                    "unqualified_controller_job_step")
        # These are values from trusted policy and validated coordinates, not
        # claims supplied by either artifact. No job ID in artifact metadata.
        return IndependentControllerProof(approved.controller_commit, p.workflow_content_sha256,
                                          p.verifier_revision, job_id, True, p.profiles, p.private_activity_playback_reviewed)

    return check_transport(read, run_id, attempt, p, prove, writer_evidence=writer_evidence)

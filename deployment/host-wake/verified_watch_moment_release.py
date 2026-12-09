"""Watch-only hosted provenance; no install, production catalog write or trust fallback."""
from dataclasses import dataclass

from verified_iphone_release import (
    RELEASE_ENVIRONMENT, REPOSITORY, REPOSITORY_ID, WORKFLOW_PATH, artifact_document,
    canonical, decode, fits, require, sha256,
)

_KIND = "ordinary_watch_moment_signed_distribution_v1"
_ARTIFACT = "ordinary-watch-moment-signed-distribution"
_MANIFEST = "release-apple-internal-4.1.20-40588-iphone-watch-moment-attest"
_TEAM = "ZEML4LPXH4"
_BUNDLE = "dev.djconnect.ios.watch"
_DIGEST = r"[a-f0-9]{64}"
_POLICY = ("platform", "bundle_id", "team_id", "signed_build", "distribution", "apns_environment")
_FIELDS = frozenset((*_POLICY, "schema_version", "kind", "repository", "candidate_sha",
                    "relay_source_sha", "run_id", "run_attempt", "manifest_id", "artifact_id",
                    "artifact_sha256", "signed_artifact_sha256", "signed_executable_sha256",
                    "signed_provisioning_profile_sha256", "aps_environment_entitlement",
                    "app_attest_environment_entitlement"))


@dataclass(frozen=True)
class ApprovedWatchMomentCandidate:
    """Immutable independently approved signing candidate, not request data."""
    source: str
    run: int
    attempt: int
    unsigned_artifact_id: str
    unsigned_artifact_sha256: str
    signed_profile_sha256: str
    hosted_artifact_id: int


def verify_watch_moment_receipt(approved, run, wrapper):
    """Compare the original redacted receipt against the approved hosted context.

    This comparison alone is not authoritative. Use verify_watch_moment_hosted_release
    with the independent protected reader to admit a catalog candidate.
    """
    require(type(approved) is ApprovedWatchMomentCandidate and
            fits(approved.source,r"[a-f0-9]{40}") and
            fits(approved.unsigned_artifact_id,r"[1-9][0-9]{0,15}") and
            fits(approved.unsigned_artifact_sha256,_DIGEST) and fits(approved.signed_profile_sha256,_DIGEST),
            "watch_candidate_approval_missing")
    require(type(wrapper) is dict and set(wrapper) == {"candidate_evidence","policy_projection"},
            "watch_receipt_shape_mismatch")
    row, policy = wrapper["candidate_evidence"], wrapper["policy_projection"]
    expected_fields = {
        "kind": _KIND, "repository": REPOSITORY, "platform": "watchos", "bundle_id": _BUNDLE, "team_id": _TEAM,
        "signed_build": "40588", "distribution": "development", "apns_environment": "sandbox",
        "aps_environment_entitlement": "development", "app_attest_environment_entitlement": "development",
        "manifest_id": _MANIFEST, "candidate_sha": approved.source, "relay_source_sha": approved.source,
        "run_id": str(run["id"]), "run_attempt": str(run["run_attempt"]),
        "artifact_id": approved.unsigned_artifact_id, "artifact_sha256": approved.unsigned_artifact_sha256,
        "signed_provisioning_profile_sha256": approved.signed_profile_sha256,
    }
    require(type(row) is dict and set(row) == _FIELDS and type(row["schema_version"]) is int and row["schema_version"] == 1
            and all(row[name] == value for name, value in expected_fields.items())
            and all(fits(row[name],_DIGEST) for name in ("signed_artifact_sha256","signed_executable_sha256")),
            "watch_receipt_scope_mismatch")
    expected = {key:row[key] for key in _POLICY}
    expected["protected_release_receipt_sha256"] = sha256(canonical(row))
    require(policy == expected,"watch_policy_projection_mismatch")
    return expected


def verify_watch_moment_hosted_release(approved, read_protected):
    """Read trusted protected artifact provenance; not a signer or catalog writer."""
    require(type(approved) is ApprovedWatchMomentCandidate and callable(read_protected) and
            type(approved.run) is int and 0 < approved.run < 10**20 and
            type(approved.attempt) is int and 0 < approved.attempt < 10**10 and
            type(approved.hosted_artifact_id) is int and approved.hosted_artifact_id > 0,
            "watch_candidate_approval_missing")
    root=f"repos/{REPOSITORY}"
    run=decode(read_protected(f"{root}/actions/runs/{approved.run}"))
    require(run.get("id") == approved.run and run.get("path") == WORKFLOW_PATH and
            run.get("head_branch") == "main" and run.get("event") == "workflow_dispatch" and
            run.get("status") == "completed" and run.get("conclusion") == "success" and
            (run.get("repository") or {}).get("id") == REPOSITORY_ID and
            (run.get("head_repository") or {}).get("id") == REPOSITORY_ID and
            run.get("head_sha") == approved.source and run.get("run_attempt") == approved.attempt,
            "untrusted_watch_workflow_run")
    env=decode(read_protected(f"{root}/environments/{RELEASE_ENVIRONMENT}"))
    branches=decode(read_protected(f"{root}/environments/{RELEASE_ENVIRONMENT}/deployment-branch-policies"))
    require(env.get("name") == RELEASE_ENVIRONMENT and
            env.get("deployment_branch_policy") == {"protected_branches": False, "custom_branch_policies": True} and
            branches.get("total_count") == 1 and
            [(row.get("name"),row.get("type")) for row in branches.get("branch_policies",[])] == [("main","branch")],
            "untrusted_watch_release_environment")
    index=decode(read_protected(f"{root}/actions/runs/{approved.run}/artifacts?per_page=100"))
    artifacts=index.get("artifacts")
    require(isinstance(artifacts,list) and 1 <= len(artifacts) <= 100 and index.get("total_count") == len(artifacts),
            "incomplete_watch_artifact_index")
    entry_id, wrapper=artifact_document(read_protected,artifacts,_ARTIFACT,
                                        f"{_ARTIFACT}-{approved.run}-{approved.attempt}.json",run)
    require(entry_id == approved.hosted_artifact_id,"watch_artifact_identity_mismatch")
    return verify_watch_moment_receipt(approved,run,wrapper)

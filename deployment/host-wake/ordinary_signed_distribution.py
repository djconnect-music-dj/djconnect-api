"""Verify the protected Apple distribution receipt before catalog publication."""

from dataclasses import dataclass
from typing import Callable

from verified_iphone_release import (
    BUNDLE, IPAD_WORKFLOW_PATH, REPOSITORY, REPOSITORY_ID, RELEASE_ENVIRONMENT, TEAM, WORKFLOW_PATH,
    artifact_document, canonical, decode, fits, github_read, require, sha256,
)

TESTFLIGHT_WORKFLOW_PATH = ".github/workflows/testflight-beta.yml"
TESTFLIGHT_ENVIRONMENT = "testflight-beta"
ARTIFACT = "host-wake-signed-distribution"
_KIND = "ordinary_host_wake_signed_distribution_v1"
_FIELDS = frozenset((
    "schema_version", "kind", "repository", "run_id", "run_attempt", "relay_source_sha",
    "candidate_sha", "distribution", "signed_bundle_id", "signed_bundle_build", "signed_team_id",
    "signed_executable_sha256", "signed_artifact_sha256", "signed_artifact_digest_format",
    "aps_environment_entitlement", "app_attest_environment_entitlement", "device_families",
))
_ACTIVITYKIT_UPDATE_FIELD = "activitykit_update_scope"
_ACTIVITYKIT_UPDATE_SCOPE = "neutral_existing_activity_v1"
_ACTIVITYKIT_PLAYBACK_FIELD = "activitykit_playback_update_scope"
_ACTIVITYKIT_PLAYBACK_SCOPE = "private_existing_activity_playback_v1"
_WORKFLOWS = {
    WORKFLOW_PATH: (RELEASE_ENVIRONMENT, "development", "development", "sandbox", "djconnect-signed-app-tree-v1"),
    IPAD_WORKFLOW_PATH: (RELEASE_ENVIRONMENT, "development", "development", "sandbox", "djconnect-signed-app-tree-v1"),
    TESTFLIGHT_WORKFLOW_PATH: (TESTFLIGHT_ENVIRONMENT, "testflight", "production", "production", "sha256-ipa-v1"),
}


@dataclass(frozen=True)
class DistributionCatalogInsert:
    """Immutable project-family evidence, without any native account/device scope."""

    parameters: tuple
    sql: str = """INSERT INTO ordinary_host_wake_distributions
        (run_id,run_attempt,candidate_sha,bundle_id,build,team_id,distribution,apns_environment,
         artifact_sha256,signed_receipt_sha256,receipt_json,ios,ipados)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(run_id,run_attempt) DO UPDATE SET run_id=excluded.run_id
        WHERE receipt_json=excluded.receipt_json AND signed_receipt_sha256=excluded.signed_receipt_sha256
        RETURNING run_id,run_attempt"""


def verify_ordinary_distribution_ingest(run_id: int, read_release: Callable[[str], bytes] = github_read):
    """Prepare one exact evidence write from independently read protected data.

    Deployment automation still owns executing this prepared statement. Do not
    take receipt JSON or a claimed environment from an app or installation.
    """
    require(type(run_id) is int and 0 < run_id < 10**20, "invalid_workflow_run_id")
    root = f"repos/{REPOSITORY}"
    run = decode(read_release(f"{root}/actions/runs/{run_id}"))
    path = run.get("path")
    require(isinstance(path, str) and path in _WORKFLOWS and run.get("id") == run_id and
            run.get("head_branch") == "main" and run.get("event") == "workflow_dispatch" and
            run.get("status") == "completed" and run.get("conclusion") == "success" and
            (run.get("repository") or {}).get("id") == REPOSITORY_ID and
            (run.get("head_repository") or {}).get("id") == REPOSITORY_ID and
            fits(run.get("head_sha"), r"[a-f0-9]{40}") and
            type(run.get("run_attempt")) is int and run["run_attempt"] > 0, "untrusted_workflow_run")
    environment_name, distribution, entitlement, apns, digest_format = _WORKFLOWS[path]
    environment = decode(read_release(f"{root}/environments/{environment_name}"))
    branches = decode(read_release(f"{root}/environments/{environment_name}/deployment-branch-policies"))
    require(environment.get("name") == environment_name and
            environment.get("deployment_branch_policy") == {"protected_branches": False, "custom_branch_policies": True} and
            branches.get("total_count") == 1 and
            [(item.get("name"), item.get("type")) for item in branches.get("branch_policies", [])] == [("main", "branch")],
            "untrusted_release_environment")
    index = decode(read_release(f"{root}/actions/runs/{run_id}/artifacts?per_page=100"))
    artifacts = index.get("artifacts")
    require(isinstance(artifacts, list) and 1 <= len(artifacts) <= 100 and index.get("total_count") == len(artifacts),
            "incomplete_release_artifact_index")
    _, wrapper = artifact_document(read_release, artifacts, ARTIFACT, f"{ARTIFACT}-{run_id}-{run['run_attempt']}.json", run)
    payload = wrapper.get("payload")
    receipt_sha = wrapper.get("signed_environment_receipt_sha256")
    require(set(wrapper) == {"payload", "signed_environment_receipt_sha256"} and isinstance(payload, dict) and
            _FIELDS <= set(payload) <= _FIELDS | {_ACTIVITYKIT_UPDATE_FIELD, _ACTIVITYKIT_PLAYBACK_FIELD} and
            sha256(canonical(payload)) == receipt_sha, "distribution_receipt_mismatch")
    require((_ACTIVITYKIT_UPDATE_FIELD not in payload or payload[_ACTIVITYKIT_UPDATE_FIELD] == _ACTIVITYKIT_UPDATE_SCOPE)
            and (_ACTIVITYKIT_PLAYBACK_FIELD not in payload
                 or payload[_ACTIVITYKIT_PLAYBACK_FIELD] == _ACTIVITYKIT_PLAYBACK_SCOPE),
            "distribution_activitykit_scope_mismatch")
    families = payload["device_families"]
    require(type(payload["schema_version"]) is int and payload["schema_version"] == 1 and payload["kind"] == _KIND and
            payload["repository"] == REPOSITORY and payload["run_id"] == str(run_id) and
            payload["run_attempt"] == str(run["run_attempt"]) and payload["relay_source_sha"] == run["head_sha"] and
            fits(payload["candidate_sha"], r"[a-f0-9]{40}") and payload["distribution"] == distribution and
            payload["signed_bundle_id"] == BUNDLE and payload["signed_team_id"] == TEAM and
            fits(payload["signed_bundle_build"], r"[1-9][0-9]{0,19}") and
            all(fits(payload[field], r"[a-f0-9]{64}") for field in ("signed_executable_sha256", "signed_artifact_sha256")) and
            payload["signed_artifact_digest_format"] == digest_format and payload["aps_environment_entitlement"] == entitlement and
            payload["app_attest_environment_entitlement"] == entitlement and isinstance(families, list) and
            all(type(item) is int for item in families) and families in ([1], [2], [1, 2]), "distribution_receipt_scope_mismatch")
    return DistributionCatalogInsert((
        str(run_id), str(run["run_attempt"]), payload["candidate_sha"], BUNDLE, payload["signed_bundle_build"], TEAM,
        distribution, apns, payload["signed_artifact_sha256"], receipt_sha, canonical(payload).decode("ascii"),
        int(1 in families), int(2 in families),
    ))

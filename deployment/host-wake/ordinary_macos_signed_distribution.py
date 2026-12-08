"""Verify retained Mac development evidence from the guarded Apple relay."""

from dataclasses import dataclass

from verified_iphone_release import (
    REPOSITORY, REPOSITORY_ID, TEAM, artifact_document, canonical, decode, fits, github_read, require, sha256,
)

MAC_WORKFLOW_PATH = ".github/workflows/apple-secure-distribution-relay.yml"
MAC_RELEASE_ENVIRONMENT = "apple-secure-distribution"
MAC_ARTIFACT = "ordinary-mac-alert-signed-distribution"
_MAC_KIND = "ordinary_mac_alert_signed_distribution_v1"
_HEX_64 = r"[a-f0-9]{64}"
_PAYLOAD = frozenset((
    "schema_version", "kind", "candidate_sha", "signed_artifact_sha256", "signed_executable_sha256",
    "signed_bundle_id", "signed_team_id", "signed_bundle_build", "distribution", "apns_environment",
    "aps_environment_entitlement", "app_attest_environment_entitlement", "mac_app_attest_opt_in",
))
_SOURCE = frozenset(("repository", "run_id", "run_attempt", "relay_source_sha", "manifest_id",
                      "unsigned_artifact_id", "unsigned_artifact_sha256"))


@dataclass(frozen=True)
class MacDistributionCatalogInsert:
    parameters: tuple
    # Retired rows stay retired; the protected artifact must be byte-identical.
    sql: str = """INSERT INTO ordinary_macos_alert_distributions
        (run_id,run_attempt,signed_receipt_sha256,build,receipt_json,intake_provenance_json)
        VALUES(?,?,?,?,?,?) ON CONFLICT(run_id,run_attempt) DO UPDATE SET run_id=excluded.run_id
        WHERE receipt_json=excluded.receipt_json AND signed_receipt_sha256=excluded.signed_receipt_sha256
          AND intake_provenance_json=excluded.intake_provenance_json
        RETURNING run_id,run_attempt"""


def verify_macos_distribution_ingest(run_id, read_release=github_read):
    """The protected step verifies the signature and archive; cross-check its
    immutable workflow and evidence custody independently. No device claim."""
    require(type(run_id) is int and 0 < run_id < 10**20, "invalid_macos_workflow_run_id")
    root = f"repos/{REPOSITORY}"
    run = decode(read_release(f"{root}/actions/runs/{run_id}"))
    require(run.get("path") == MAC_WORKFLOW_PATH and run.get("id") == run_id and run.get("head_branch") == "main" and
            run.get("event") == "workflow_dispatch" and run.get("status") == "completed" and run.get("conclusion") == "success" and
            (run.get("repository") or {}).get("id") == REPOSITORY_ID and (run.get("head_repository") or {}).get("id") == REPOSITORY_ID and
            fits(run.get("head_sha"), r"[a-f0-9]{40}") and type(run.get("run_attempt")) is int and 0 < run["run_attempt"] < 10**10,
            "untrusted_macos_workflow_run")
    environment = decode(read_release(f"{root}/environments/{MAC_RELEASE_ENVIRONMENT}"))
    branches = decode(read_release(f"{root}/environments/{MAC_RELEASE_ENVIRONMENT}/deployment-branch-policies"))
    require(environment.get("name") == MAC_RELEASE_ENVIRONMENT and
            environment.get("deployment_branch_policy") == {"protected_branches": False, "custom_branch_policies": True} and
            branches.get("total_count") == 1 and
            [(item.get("name"), item.get("type")) for item in branches.get("branch_policies", [])] == [("main", "branch")],
            "untrusted_macos_release_environment")
    run_artifacts = decode(read_release(f"{root}/actions/runs/{run_id}/artifacts?per_page=100"))
    artifacts = run_artifacts.get("artifacts")
    require(isinstance(artifacts, list) and 1 <= len(artifacts) <= 100 and run_artifacts.get("total_count") == len(artifacts),
            "incomplete_macos_release_artifacts")
    attestation_id, wrapper = artifact_document(read_release, artifacts, MAC_ARTIFACT,
                                               f"{MAC_ARTIFACT}-{run_id}-{run['run_attempt']}.json", run)
    payload, source, digest = wrapper.get("payload"), wrapper.get("source"), wrapper.get("signed_environment_receipt_sha256")
    require(set(wrapper) == {"payload", "source", "signed_environment_receipt_sha256"} and
            isinstance(payload, dict) and set(payload) == _PAYLOAD and isinstance(source, dict) and set(source) == _SOURCE and
            sha256(canonical(payload)) == digest, "macos_distribution_receipt_mismatch")
    require(source["repository"] == REPOSITORY and source["run_id"] == str(run_id) and
            source["run_attempt"] == str(run["run_attempt"]) and source["relay_source_sha"] == run["head_sha"] and
            fits(source["manifest_id"], r"release-apple-internal-[A-Za-z0-9][A-Za-z0-9._-]{0,112}") and
            fits(source["unsigned_artifact_id"], r"[1-9][0-9]{0,19}") and
            fits(source["unsigned_artifact_sha256"], _HEX_64), "macos_distribution_source_mismatch")
    require(type(payload["schema_version"]) is int and payload["schema_version"] == 1 and payload["kind"] == _MAC_KIND and
            fits(payload["candidate_sha"], r"[a-f0-9]{40}") and payload["distribution"] == "development" and
            payload["signed_bundle_id"] == "dev.djconnect.mac" and payload["signed_team_id"] == TEAM and
            fits(payload["signed_bundle_build"], r"[1-9][0-9]{0,19}") and
            payload["signed_artifact_sha256"] != source["unsigned_artifact_sha256"] and
            all(fits(payload[field], _HEX_64) for field in ("signed_executable_sha256", "signed_artifact_sha256")) and
            payload["apns_environment"] == "sandbox" and payload["aps_environment_entitlement"] == "development" and
            payload["app_attest_environment_entitlement"] == "development" and payload["mac_app_attest_opt_in"] == "CDhash",
            "macos_distribution_receipt_scope_mismatch")
    # The existing intake token can read only the organization Apple repo.
    # An unverified or personal upstream archive cannot provide this grant.
    source_artifact = decode(read_release(f"{root}/actions/artifacts/{source['unsigned_artifact_id']}"))
    authority = source_artifact.get("workflow_run") or {}
    require(type(source_artifact.get("id")) is int and str(source_artifact["id"]) == source["unsigned_artifact_id"] and
            source_artifact.get("digest") == "sha256:" + source["unsigned_artifact_sha256"] and
            authority.get("head_sha") == payload["candidate_sha"] and authority.get("head_branch") == "main" and
            authority.get("head_repository_id") == REPOSITORY_ID and authority.get("repository_id") == REPOSITORY_ID,
            "macos_distribution_candidate_mismatch")
    artifact = next(item for item in artifacts if isinstance(item, dict) and item.get("id") == attestation_id)
    provenance = {**source, "evidence_artifact_id": str(attestation_id), "evidence_artifact_digest": artifact["digest"]}
    return MacDistributionCatalogInsert((
        str(run_id), str(run["run_attempt"]), digest, payload["signed_bundle_build"], canonical(payload).decode("ascii"),
        canonical(provenance).decode("ascii"),
    ))

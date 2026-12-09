"""Verify retained Mac development evidence from the guarded Apple relay."""

from dataclasses import dataclass
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from verified_iphone_release import (
    REPOSITORY, REPOSITORY_ID, TEAM, artifact_document, canonical, decode, fits, github_read, require, sha256,
)

MAC_WORKFLOW_PATH = ".github/workflows/apple-secure-distribution-relay.yml"
MAC_RELEASE_ENVIRONMENT = "apple-secure-distribution"
MAC_ARTIFACT = "ordinary-mac-alert-signed-distribution"
MAC_MANIFEST_ID = "release-apple-internal-4.1.19-40587-push-devices"
MAC_MANIFEST_PATH = "docs/release/PLATFORM_4_1_APPLE_40587_PUSH_DEVICES_OPERATIONAL_MANIFEST.json"
PROFILED_MAC_MANIFEST_ID = "release-apple-internal-4.1.21-40589-mac-mini"
PROFILED_MAC_MANIFEST_PATH = "docs/release/PLATFORM_4_1_APPLE_40589_MAC_MINI_OPERATIONAL_MANIFEST.json"
PROFILED_MAC_MANIFEST_REF = "8803eefcafe119ca83d6f8cfff85fd4203ff4976"
PROFILED_MAC_SOURCE = "545deabe87b5f4714ac77fa3209c4d38ef6c0957"
PROFILED_MAC_ATTESTATION = "macos_sandbox_apns_production_app_attest_v1"
_CORE_REPO = "djconnect-music-dj/djconnect"
_CORE_REPO_ID = 1258575431
_PRIVATE_RELEASE_REPO_ID = 1444773078
_RELEASE_VERSION = "4.1.19"
_RELEASE_BUILD = "40587"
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


class _NoManifestRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        raise URLError("canonical_mac_manifest_redirect")


def read_core_manifest(manifest_id=MAC_MANIFEST_ID):
    """Only these public, fixed reads; no relay, signing or private asset token."""
    opener = build_opener(_NoManifestRedirect())

    def read(url):
        request = Request(url, headers={"User-Agent": "DJConnect-protected-Mac-catalog-intake"})
        try:
            with opener.open(request, timeout=15) as result:
                data = result.read(131_073)
        except (URLError, OSError):
            require(False, "canonical_mac_manifest_unavailable")
        return decode(data)

    identity = read(f"https://api.github.com/repositories/{_CORE_REPO_ID}")
    require(identity.get("id") == _CORE_REPO_ID and identity.get("full_name") == _CORE_REPO
            and identity.get("default_branch") == "main", "canonical_mac_manifest_repository_mismatch")
    require(manifest_id in (MAC_MANIFEST_ID, PROFILED_MAC_MANIFEST_ID), "canonical_mac_manifest_unavailable")
    ref, path = (("main", MAC_MANIFEST_PATH) if manifest_id == MAC_MANIFEST_ID
                 else (PROFILED_MAC_MANIFEST_REF, PROFILED_MAC_MANIFEST_PATH))
    return read(f"https://raw.githubusercontent.com/{_CORE_REPO}/{ref}/{path}")


def verify_manifest_binding(manifest, source, payload):
    """Match the exact guarded private Release asset, not a workflow artifact.

    The successful Apple relay independently verified the private repository,
    Release asset metadata and SHA-256 of downloaded bytes before signing.
    The public canonical manifest binds its evidence without expanding custody.
    """
    profiled = source["manifest_id"] == PROFILED_MAC_MANIFEST_ID
    manifest_id = PROFILED_MAC_MANIFEST_ID if profiled else MAC_MANIFEST_ID
    version, build = ("4.1.21", "40589") if profiled else (_RELEASE_VERSION, _RELEASE_BUILD)
    require(isinstance(manifest, dict) and type(manifest.get("schema_version")) is int and
            manifest.get("schema_version") == 1 and manifest.get("kind") == "platform_release_operational_manifest" and
            manifest.get("manifest_id") == source["manifest_id"] == manifest_id and
            manifest.get("status") in ("APPROVED_DEPLOYMENT_DISPATCH_PENDING", "APPROVED_PARTIAL_DEPLOYMENT_OPERATIONAL") and
            isinstance(manifest.get("approval"), dict) and manifest["approval"].get("state") == "APPROVED" and
            manifest.get("release_profile") == "INTERNAL_RELEASE" and manifest.get("platform_version") == "4.1" and
            manifest.get("release_version") == version, "macos_distribution_manifest_unapproved")
    repos, bindings = manifest.get("repositories"), manifest.get("artifact_bindings")
    require(isinstance(repos, list) and all(isinstance(item, dict) for item in repos) and
            isinstance(bindings, list) and all(isinstance(item, dict) for item in bindings), "macos_distribution_manifest_shape")
    apps = [item for item in repos if item.get("repository") in (REPOSITORY, "pcvantol/djconnect-app")]
    require(len(apps) == 1 and apps[0].get("repository") == REPOSITORY and
            apps[0].get("source_sha") == payload["candidate_sha"] and apps[0].get("version") == version and
            str(apps[0].get("build_number")) == payload["signed_bundle_build"] == build and
            (not profiled or payload["candidate_sha"] == PROFILED_MAC_SOURCE),
            "macos_distribution_manifest_source_mismatch")
    asset_id = int(source["unsigned_artifact_id"])
    matches = [item for item in bindings if item.get("github_release_asset_id") == asset_id]
    require(len(matches) == 1, "macos_distribution_manifest_asset_ambiguous")
    binding = matches[0]
    target = binding.get("target_device")
    require(target in (("macmini",) if profiled else ("macmini", "macbook")) and binding.get("target") == "apple_private_device" and
            len([item for item in bindings if item.get("target") == "apple_private_device" and
                 item.get("target_device") == target]) == 1 and
            type(binding.get("github_repository_id")) is int and binding["github_repository_id"] == _PRIVATE_RELEASE_REPO_ID and
            type(binding.get("github_release_asset_id")) is int and binding.get("artifact_id") == str(asset_id) and
            binding.get("artifact_sha256") == source["unsigned_artifact_sha256"] and
            binding.get("signing") == "local_developer_provisioning_required" and
            binding.get("paired_watch_validation") == "disabled", "macos_distribution_manifest_asset_mismatch")
    constraints = manifest.get("deployment_constraints")
    require(isinstance(constraints, dict), "macos_distribution_manifest_target_mismatch")
    dispatch = constraints.get("dispatch_now")
    receipt_only = constraints.get("signing_receipt_only")
    require((isinstance(dispatch, list) and target in dispatch and
             ("signing_receipt_only" not in constraints or dispatch == [target])) or receipt_only == [target],
            "macos_distribution_manifest_target_mismatch")
    return target


def verify_macos_distribution_ingest(run_id, read_release=github_read, read_manifest=read_core_manifest):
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
    profiled = isinstance(source, dict) and source.get("manifest_id") == PROFILED_MAC_MANIFEST_ID
    fields = _PAYLOAD | {"attestation_profile"} if profiled else _PAYLOAD
    require(set(wrapper) == {"payload", "source", "signed_environment_receipt_sha256"} and
            isinstance(payload, dict) and set(payload) == fields and isinstance(source, dict) and set(source) == _SOURCE and
            sha256(canonical(payload)) == digest, "macos_distribution_receipt_mismatch")
    require(source["repository"] == REPOSITORY and source["run_id"] == str(run_id) and
            source["run_attempt"] == str(run["run_attempt"]) and source["relay_source_sha"] == run["head_sha"] and
            source["manifest_id"] in (MAC_MANIFEST_ID, PROFILED_MAC_MANIFEST_ID) and
            fits(source["unsigned_artifact_id"], r"[1-9][0-9]{0,19}") and
            fits(source["unsigned_artifact_sha256"], _HEX_64), "macos_distribution_source_mismatch")
    require(type(payload["schema_version"]) is int and payload["schema_version"] == (2 if profiled else 1) and
            payload["kind"] == ("ordinary_mac_alert_signed_distribution_v2" if profiled else _MAC_KIND) and
            fits(payload["candidate_sha"], r"[a-f0-9]{40}") and payload["distribution"] == "development" and
            payload["signed_bundle_id"] == "dev.djconnect.mac" and payload["signed_team_id"] == TEAM and
            fits(payload["signed_bundle_build"], r"[1-9][0-9]{0,19}") and
            payload["signed_artifact_sha256"] != source["unsigned_artifact_sha256"] and
            all(fits(payload[field], _HEX_64) for field in ("signed_executable_sha256", "signed_artifact_sha256")) and
            payload["apns_environment"] == "sandbox" and payload["aps_environment_entitlement"] == "development" and
            payload["mac_app_attest_opt_in"] == "CDhash" and
            ((payload["app_attest_environment_entitlement"] is None and
              payload["attestation_profile"] == PROFILED_MAC_ATTESTATION) if profiled else
             payload["app_attest_environment_entitlement"] == "development"),
            "macos_distribution_receipt_scope_mismatch")
    manifest = read_manifest(PROFILED_MAC_MANIFEST_ID) if profiled else read_manifest()
    target = verify_manifest_binding(manifest, source, payload)
    artifact = next(item for item in artifacts if isinstance(item, dict) and item.get("id") == attestation_id)
    provenance = {**source, "target_device": target, "unsigned_release_repository_id": _PRIVATE_RELEASE_REPO_ID,
                  "core_manifest_sha256": sha256(canonical(manifest)), "evidence_artifact_id": str(attestation_id),
                  "evidence_artifact_digest": artifact["digest"]}
    return MacDistributionCatalogInsert((
        str(run_id), str(run["run_attempt"]), digest, payload["signed_bundle_build"], canonical(payload).decode("ascii"),
        canonical(provenance).decode("ascii"),
    ))

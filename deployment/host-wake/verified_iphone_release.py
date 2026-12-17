"""Read protected Apple host release evidence without publishing operator policy."""

from dataclasses import dataclass
import hashlib
import io
import json
import os
import re
import subprocess
from typing import Callable
from zipfile import BadZipFile, ZipFile

REPOSITORY = "djconnect-music-dj/djconnect-app"
REPOSITORY_ID = 1264041589
WORKFLOW_PATH = ".github/workflows/apple-iphone-secure-distribution-relay.yml"
RELEASE_ENVIRONMENT = "apple-secure-distribution"
BUNDLE = "dev.djconnect.ios"
IPAD_WORKFLOW_PATH = ".github/workflows/apple-ipad-secure-distribution-relay.yml"
SHARED_RELEASE_FIELDS = ("candidate_sha", "manifest_id", "artifact_id", "artifact_sha256")
RECEIPT_FIELDS = frozenset(SHARED_RELEASE_FIELDS).union(
    (
        "kind", "target_device", "repository", "relay_source_sha", "run_id",
        "run_attempt", "signed_bundle_id", "signed_bundle_version",
        "signed_bundle_build", "signed_artifact_digest_format", "signed_artifact_sha256",
        "signed_provisioning_profile_sha256", "signed_executable_sha256",
        "aps_environment_entitlement", "apns_environment",
        "app_attest_environment_entitlement",
    )
)


class ReleaseRejected(ValueError):
    """Fixed evidence-rejection category without raw artifacts or caller data."""


def require(value, reason):
    if not value:
        raise ReleaseRejected(reason)


def fits(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def decode(content, *, max_bytes=131_072):
    require(isinstance(content, bytes) and 0 < len(content) <= max_bytes, "invalid_document_size")

    def fields(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs), "duplicate_document_field")
        return value

    try:
        value = json.loads(content.decode("utf-8"), object_pairs_hook=fields)
    except (UnicodeError, ValueError):
        raise ReleaseRejected("invalid_document") from None
    require(isinstance(value, dict), "invalid_document_shape")
    return value


def sha256(content):
    return hashlib.sha256(content).hexdigest()


@dataclass(frozen=True)
class HostReleaseProfile:
    platform: str
    relay_device: str
    physical_target: str
    workflow_path: str


IPHONE = HostReleaseProfile("ios", "iphone", "iphone", WORKFLOW_PATH)
IPAD_MINI = HostReleaseProfile("ipados", "ipad", "ipad-mini", IPAD_WORKFLOW_PATH)


@dataclass(frozen=True)
class VerifiedHostRelease:
    build: str
    signed_artifact_sha256: str
    signed_environment_receipt_sha256: str
    apns_environment: str
    app_attest_environment: str
    run_id: int
    candidate_sha: str
    signed_receipt_artifact_id: int
    physical_deployment_artifact_id: int
    relay_source_sha: str
    manifest_id: str
    platform: str


def github_read(path):
    """Fixed official repository endpoints, using the operator's existing gh session."""
    require(path.startswith(f"repos/{REPOSITORY}/actions/") or
            path.startswith(f"repos/{REPOSITORY}/environments/"), "unexpected_provider_path")
    return _github_read_permitted(path)


def project_release_github_read(path):
    if path == "installation/repositories?per_page=2":
        # Exact token-scope proof used by the existing protected Actions job.
        # Successful provider response is still validated by the controller port.
        return _github_read_permitted(path)
    return github_read(path)


def _github_read_permitted(path):
    env = {k: v for k, v in os.environ.items() if k != "GH_DEBUG"}
    env["GH_PROMPT_DISABLED"] = "1"
    try:
        result = subprocess.run(
            ["gh", "api", "--allow-escape-sequences", path], env=env, capture_output=True, check=True, timeout=25
        )
    except (OSError, subprocess.SubprocessError):
        raise ReleaseRejected("github_release_evidence_unavailable") from None
    return result.stdout


def artifact_document(read, artifacts, name, filename, run, *, expected_branch="main"):
    hits = [item for item in artifacts if isinstance(item, dict) and item.get("name") == name]
    require(len(hits) == 1, "missing_or_ambiguous_artifact")
    item = hits[0]
    artifact_id = item.get("id")
    producer = item.get("workflow_run") or {}
    require(
        type(artifact_id) is int and artifact_id > 0 and item.get("expired") is False and
        producer.get("id") == run["id"] and producer.get("head_sha") == run["head_sha"] and
        producer.get("repository_id") == REPOSITORY_ID and
        producer.get("head_repository_id") == REPOSITORY_ID and producer.get("head_branch") == expected_branch and
        fits(item.get("digest"), r"sha256:[a-f0-9]{64}") and
        type(item.get("size_in_bytes")) is int and 1 <= item["size_in_bytes"] <= 131_072,
        "untrusted_artifact_metadata",
    )
    raw = read(f"repos/{REPOSITORY}/actions/artifacts/{artifact_id}/zip")
    require(0 < len(raw) <= 131_072 and sha256(raw) == item["digest"][7:], "artifact_digest_mismatch")
    try:
        with ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            require(
                len(entries) == 1 and entries[0].filename == filename and
                1 <= entries[0].file_size <= 8192 and not entries[0].is_dir(),
                "unexpected_artifact_entry",
            )
            with archive.open(entries[0]) as source:
                content = source.read(8193)
            require(len(content) <= 8192, "invalid_artifact_entry_size")
    except (BadZipFile, OSError, ValueError, RuntimeError):
        raise ReleaseRejected("invalid_artifact_archive") from None
    return artifact_id, decode(content)


def _verify_protected_host_release(run_id, read, profile):
    """Download both authoritative artifacts from the same successful protected run.

    Call on the API owner side with its trusted read port, never with client files.
    The signed-host receipt is intentionally retained even for failed installations.
    Require its separate successful physical deployment sibling before using it.
    """
    require(type(run_id) is int and 0 < run_id < 10**20, "invalid_workflow_run_id")
    root = f"repos/{REPOSITORY}"
    run = decode(read(f"{root}/actions/runs/{run_id}"))
    require(
        run.get("id") == run_id and run.get("path") == profile.workflow_path and
        run.get("head_branch") == "main" and run.get("event") == "workflow_dispatch" and
        run.get("status") == "completed" and run.get("conclusion") == "success" and
        (run.get("repository") or {}).get("id") == REPOSITORY_ID and
        (run.get("head_repository") or {}).get("id") == REPOSITORY_ID and
        fits(run.get("head_sha"), r"[a-f0-9]{40}") and
        type(run.get("run_attempt")) is int and run["run_attempt"] > 0,
        "untrusted_workflow_run",
    )
    environment = decode(read(f"{root}/environments/{RELEASE_ENVIRONMENT}"))
    branches = decode(read(f"{root}/environments/{RELEASE_ENVIRONMENT}/deployment-branch-policies"))
    require(
        environment.get("name") == RELEASE_ENVIRONMENT and
        environment.get("deployment_branch_policy") == {
            "protected_branches": False, "custom_branch_policies": True
        } and branches.get("total_count") == 1 and [
            (item.get("name"), item.get("type")) for item in branches.get("branch_policies", [])
        ] == [("main", "branch")],
        "untrusted_release_environment",
    )

    details = decode(read(f"{root}/actions/runs/{run_id}/artifacts?per_page=100"))
    artifacts = details.get("artifacts")
    require(
        isinstance(artifacts, list) and 2 <= len(artifacts) <= 100 and
        details.get("total_count") == len(artifacts),
        "incomplete_release_artifact_index",
    )
    slug = "apple-" + profile.relay_device
    receipt_id, receipt = artifact_document(
        read, artifacts, slug + "-signed-host-receipt",
        f"{slug}-signed-host-{run_id}-{run['run_attempt']}.json", run,
    )
    physical_id, physical = artifact_document(
        read, artifacts, slug + "-deployment-evidence", slug + "-deployment-evidence.json", run,
    )
    payload = receipt.get("payload")
    digest = receipt.get("signed_environment_receipt_sha256")
    require(
        set(receipt) == {"payload", "signed_environment_receipt_sha256"} and
        isinstance(payload, dict) and set(payload) == RECEIPT_FIELDS and
        sha256(canonical(payload)) == digest and
        payload["kind"] == "apple_private_" + profile.physical_target.replace("-", "_") + "_signed_host_v1" and
        payload["repository"] == REPOSITORY and payload["target_device"] == profile.physical_target and
        payload["signed_bundle_id"] == BUNDLE and
        payload["signed_artifact_digest_format"] == "djconnect-signed-app-tree-v1" and
        payload["relay_source_sha"] == run["head_sha"] and payload["run_id"] == str(run_id) and
        payload["run_attempt"] == str(run["run_attempt"]) and
        payload["aps_environment_entitlement"] == "development" and
        payload["apns_environment"] == "sandbox" and
        payload["app_attest_environment_entitlement"] == "development" and
        fits(payload["candidate_sha"], r"[a-f0-9]{40}") and
        fits(payload["artifact_id"], r"[1-9][0-9]{0,19}") and
        all(fits(payload[key], r"[a-f0-9]{64}") for key in (
            "artifact_sha256", "signed_artifact_sha256", "signed_provisioning_profile_sha256",
            "signed_executable_sha256",
        )),
        "signed_host_receipt_does_not_match_release",
    )
    version = payload["signed_bundle_version"]
    build = payload["signed_bundle_build"]
    require(
        fits(version, r"[0-9]+\.[0-9]+\.[0-9]+") and fits(build, r"[1-9][0-9]{0,19}") and
        fits(payload["manifest_id"], rf"release-apple-internal-{re.escape(version)}-{build}(?:-[a-z0-9-]+)?"),
        "signed_build_does_not_match_manifest",
    )
    require(
        physical.get("kind") == "apple_private_" + profile.relay_device + "_deployment" and
        physical.get("target") == "apple_private_device" and physical.get("target_device") == profile.physical_target and
        physical.get("deployment_result") == "DEPLOYED_PENDING_SMOKE" and
        all(physical.get(key) == payload[key] for key in SHARED_RELEASE_FIELDS),
        "physical_deployment_does_not_match_release",
    )
    if profile is IPAD_MINI:
        require(
            physical.get("signed_environment_receipt_sha256") == digest and
            all(physical.get(key) == payload[key] for key in (
                "repository", "run_id", "run_attempt", "relay_source_sha", "signed_artifact_sha256",
            )),
            "physical_ipad_mini_installation_does_not_match_signed_host",
        )
    return VerifiedHostRelease(
        build, payload["signed_artifact_sha256"], digest, "sandbox", "development",
        run_id, payload["candidate_sha"], receipt_id, physical_id,
        run["head_sha"], payload["manifest_id"], profile.platform,
    )


def verify_protected_iphone_release(run_id, read: Callable[[str], bytes] = github_read):
    return _verify_protected_host_release(run_id, read, IPHONE)


def verify_protected_ipad_mini_release(run_id, read: Callable[[str], bytes] = github_read):
    return _verify_protected_host_release(run_id, read, IPAD_MINI)


def _export_verified_host_release_assignment(run_id, read_release, profile):
    """Return canonical data from an independently verified protected release."""
    release = _verify_protected_host_release(run_id, read_release, profile)
    return canonical({
        "schema_version": 1,
        "kind": "verified_internal_" + profile.physical_target.replace("-", "_") + "_host_release",
        "run_id": str(release.run_id),
        "relay_source_sha": release.relay_source_sha,
        "candidate_sha": release.candidate_sha,
        "manifest_id": release.manifest_id,
        "signed_receipt_artifact_id": str(release.signed_receipt_artifact_id),
        "physical_deployment_artifact_id": str(release.physical_deployment_artifact_id),
        "signed_artifact_sha256": release.signed_artifact_sha256,
        "signed_environment_receipt_sha256": release.signed_environment_receipt_sha256,
        "bundle_version": release.build,
        "apns_environment": release.apns_environment,
        "app_attest_environment": release.app_attest_environment,
    })


def export_verified_iphone_release_assignment(run_id, read_release=github_read):
    return _export_verified_host_release_assignment(run_id, read_release, IPHONE)


def export_verified_ipad_mini_release_assignment(run_id, read_release=github_read):
    return _export_verified_host_release_assignment(run_id, read_release, IPAD_MINI)


RECEIVING_VERSION = "djc-host-app-wake-receiving/1"
POLICY_ROUTE = "/v1/push/host-app-wake/operator/native-policy"
TEAM = "ZEML4LPXH4"
DEVELOPMENT_CATEGORY = "AwAAAA=="
SCOPE_HASHES = (
    "paired_subject_binding_sha256", "owner_binding", "device_binding", "source_binding",
    "selected_ha_origin_sha256", "identity_policy_sha256", "deployment_policy_sha256",
)


@dataclass(frozen=True)
class CurrentLiveActivityConsent:
    """In-process result supplied by a trusted, paired Core owner read.

    Core returns a snapshot only while the same device's original live_activity
    grant is current and its privacy settings still allow this surface. IDs
    and signed host selection must be derived within that original role. No
    parser converts HTTP input or an affirmative boolean into this snapshot.
    """

    authorization: dict
    revision: int
    original_purpose_id: str
    original_expires_at_ms: int
    native_key_id_b64: str
    signed_artifact_sha256: str
    signed_environment_receipt_sha256: str


def current_policy_fields(consent, authorization_id, at, release):
    from base64 import b64decode, b64encode
    from binascii import Error as InvalidBase64

    require(isinstance(consent, CurrentLiveActivityConsent), "live_activity_consent_unavailable")
    auth = consent.authorization
    require(
        isinstance(auth, dict) and auth.get("version") == RECEIVING_VERSION and
        auth.get("route") == "/v1/push/host-app-wake/operator/authorize" and
        auth.get("action") == "authorize" and auth.get("method") == "POST" and
        auth.get("authorization_id") == authorization_id and
        auth.get("platform") == release.platform and auth.get("apns_environment") == release.apns_environment and
        type(consent.revision) is int and 0 < consent.revision <= 2**53 - 1 and
        fits(consent.original_purpose_id, r"[A-Za-z0-9_-]{1,128}") and
        all(fits(auth.get(key), r"[A-Za-z0-9_-]{1,128}") for key in (
            "core_install_token_record_id", "ha_install_id", "native_key_ref"
        )) and all(fits(auth.get(key), r"[a-f0-9]{64}") for key in SCOPE_HASHES),
        "live_activity_authority_mismatch",
    )
    target = auth.get("target")
    require(
        isinstance(target, dict) and set(target) == {"host_bundle_id", "installation_id"} and
        target["host_bundle_id"] == BUNDLE and fits(target["installation_id"], r"[A-Za-z0-9_-]{1,128}") and
        consent.signed_artifact_sha256 == release.signed_artifact_sha256 and
        consent.signed_environment_receipt_sha256 == release.signed_environment_receipt_sha256,
        "live_activity_device_or_signed_host_mismatch",
    )
    issued = auth.get("original_authorization_issued_at_ms")
    expires = auth.get("original_authorization_expires_at_ms")
    require(
        type(issued) is int and type(expires) is int and type(consent.original_expires_at_ms) is int and
        0 <= issued <= at < min(expires, consent.original_expires_at_ms) <= 2**53 - 1,
        "live_activity_permission_expired",
    )
    try:
        raw_key = b64decode(consent.native_key_id_b64, validate=True)
    except (InvalidBase64, TypeError, ValueError):
        raise ReleaseRejected("live_activity_device_key_mismatch") from None
    require(len(raw_key) == 32 and b64encode(raw_key).decode("ascii") == consent.native_key_id_b64,
            "live_activity_device_key_mismatch")
    return {
        "native_key_ref": auth["native_key_ref"],
        "native_key_id_b64": consent.native_key_id_b64,
        "platform": auth["platform"],
        "apns_environment": auth["apns_environment"],
        "target": dict(target),
        "expires_at": min(expires, consent.original_expires_at_ms),
        **{key: auth[key] for key in SCOPE_HASHES},
    }


def _prepare_verified_host_policy(*, run_id, authorization_id, operation_id,
                                  read_current_consent, observe_utc_ms, read_release, profile):
    """Return exact bytes for the existing private HMAC route, never send them.

    Only the protected API operator may supply the live Core consent port or
    sign these bytes. Neither Apple nor Core device callers receive that key.
    A later release is selected by its actual protected run and independently
    signed build receipt, with no fixed build number or API deploy per release.
    """
    require(fits(authorization_id, r"[A-Za-z0-9_-]{1,128}") and
            fits(operation_id, r"[A-Za-z0-9_-]{1,128}"), "invalid_operator_identity")
    require(callable(read_current_consent) and callable(observe_utc_ms), "live_activity_consent_unavailable")
    release = _verify_protected_host_release(run_id, read_release, profile)
    at = observe_utc_ms()
    require(type(at) is int and at >= 0, "invalid_operator_clock")
    first = read_current_consent(authorization_id)
    fields = current_policy_fields(first, authorization_id, at, release)
    expiry = fields.pop("expires_at")
    native_key_ref = fields.pop("native_key_ref")
    native_key = fields.pop("native_key_id_b64")
    second = read_current_consent(authorization_id)
    later = observe_utc_ms()
    require(type(later) is int and at <= later < expiry, "live_activity_permission_expired")
    current = current_policy_fields(second, authorization_id, later, release)
    require(
        first.revision == second.revision and first.original_purpose_id == second.original_purpose_id and
        current == {**fields, "native_key_ref": native_key_ref,
                    "native_key_id_b64": native_key, "expires_at": expiry},
        "live_activity_permission_changed",
    )
    return canonical({
        "version": RECEIVING_VERSION, "method": "POST", "route": POLICY_ROUTE,
        "action": "native_policy", "operation_id": operation_id,
        "authorization_id": authorization_id, "native_key_ref": native_key_ref,
        "native_key_id_b64": native_key, "profile": "host_wake_apple_properties_attestation_v3",
        "app_identifier": TEAM + "." + BUNDLE, "apns_team_id": TEAM,
        "app_attest_environment": release.app_attest_environment,
        "bundle_version": release.build,
        "allowed_launch_validation_categories_b64": [DEVELOPMENT_CATEGORY],
        "signed_host_artifact_sha256": release.signed_artifact_sha256,
        "signed_environment_receipt_sha256": release.signed_environment_receipt_sha256,
        "scope": fields, "original_policy_issued_at_ms": at, "original_policy_expires_at_ms": expiry,
    })


def prepare_verified_iphone_policy(*, run_id, authorization_id, operation_id,
                                   read_current_consent, observe_utc_ms,
                                   read_release: Callable[[str], bytes] = github_read):
    return _prepare_verified_host_policy(run_id=run_id, authorization_id=authorization_id,
        operation_id=operation_id, read_current_consent=read_current_consent,
        observe_utc_ms=observe_utc_ms, read_release=read_release, profile=IPHONE)


def prepare_verified_ipad_mini_policy(*, run_id, authorization_id, operation_id,
                                      read_current_consent, observe_utc_ms,
                                      read_release: Callable[[str], bytes] = github_read):
    return _prepare_verified_host_policy(run_id=run_id, authorization_id=authorization_id,
        operation_id=operation_id, read_current_consent=read_current_consent,
        observe_utc_ms=observe_utc_ms, read_release=read_release, profile=IPAD_MINI)

"""Offline gate for protected Apple controller evidence; no API route or D1 writer."""
from dataclasses import dataclass
from time import time_ns

from verified_iphone_release import REPOSITORY, REPOSITORY_ID, TEAM, artifact_document, canonical, decode, fits, require, sha256

CONTROLLER_BRANCH = "project-release-controller"
CONTROLLER_PATH = ".github/workflows/apple-project-release-controller.yml"
SIGN_JOB = "Sign and verify exact Apple push release"
COMMON = {"kind", "run_id", "run_attempt", "workflow_head_sha", "source_sha", "verifier_revision"}
DESCRIPTOR_FIELDS = {
    "schema_version", "kind", "profile", "platform", "bundle_id", "team_id", "build", "source_sha",
    "signed_artifact_sha256", "signed_executable_sha256", "artifact_format", "distribution", "apns_environment",
    "app_attest_environment", "app_attest_signing_shape", "roles", "expires_at_ms",
}
MOBILE = ("ios", "ipados")
WIDGET_BUNDLE = "dev.djconnect.ios.track-insight-widget"
MAC_WIDGET_BUNDLE = "dev.djconnect.mac.track-insight-widget"
WATCH_BUNDLE = "dev.djconnect.ios.watch"
WATCH_WIDGET_BUNDLE = "dev.djconnect.ios.watch.complications"
WATCH_MOMENTS_CAPABILITY = "watch_moment_app_attest_v1"
EXTENSION_FIELDS = {"extension_bundle_id", "extension_executable_sha256"}
ALERTS = ["ask_dj", "moments"]
PRIVATE_PLAYBACK = "private_existing_activity_playback_v1"
PLAYBACK_SCOPE = "activitykit_playback_update_scope"
PLAYBACK_ALERTS = ["ask_dj", "live_activity", "moments"]
INTERNAL_PROFILES = ("ios_internal", "macos_internal")
TESTFLIGHT_PROFILES = ("ios_testflight", "ios_widget_testflight")
TESTFLIGHT_WATCH_PROFILES = (*TESTFLIGHT_PROFILES, "watch_widget_testflight")
INTERNAL_NATIVE_WATCH_PROFILES = ("watch_moments_internal",)
TESTFLIGHT_NATIVE_WATCH_PROFILES = ("watch_moments_testflight",)
MOBILE_WIDGET_PROFILES = ("ios_internal", "ios_widget_internal")
INTERNAL_WATCH_STACK_PROFILES = (*MOBILE_WIDGET_PROFILES, "watch_widget_internal")
INTERNAL_PAIRED_WATCH_PROFILES = (*INTERNAL_WATCH_STACK_PROFILES, *INTERNAL_NATIVE_WATCH_PROFILES)
MAC_WIDGET_PROFILES = ("macos_internal", "macos_widget_internal")
CONTROLLER_SCOPES = (INTERNAL_PROFILES, TESTFLIGHT_PROFILES, TESTFLIGHT_WATCH_PROFILES,
                     TESTFLIGHT_NATIVE_WATCH_PROFILES, MAC_WIDGET_PROFILES, MOBILE_WIDGET_PROFILES,
                     INTERNAL_WATCH_STACK_PROFILES, INTERNAL_NATIVE_WATCH_PROFILES, INTERNAL_PAIRED_WATCH_PROFILES)
PROFILE_RULES = {
    # platforms, bundle, distribution, format, APNs realm, App Attest realm,
    # separate signing-evidence shape, allowed role set.
    "ios_internal": (MOBILE, "dev.djconnect.ios", "development", "djconnect-signed-app-tree-v1",
                     "sandbox", "development", "development", ALERTS),
    "macos_internal": (("macos",), "dev.djconnect.mac", "development", "djconnect-signed-app-tree-v1",
                       "sandbox", "production", "mac_cdhash_no_environment", ALERTS),
    "ios_widget_internal": (MOBILE, "dev.djconnect.ios", "development", "djconnect-signed-app-tree-v1",
                            "sandbox", "development", "development", ["widgetkit"]),
    "macos_widget_internal": (("macos",), "dev.djconnect.mac", "development", "djconnect-signed-app-tree-v1",
                              "sandbox", "production", "mac_cdhash_no_environment", ["widgetkit"]),
    "ios_testflight": (MOBILE, "dev.djconnect.ios", "testflight", "sha256-ipa-v1",
                       "production", "production", "production", ALERTS),
    "ios_widget_testflight": (MOBILE, "dev.djconnect.ios", "testflight", "sha256-ipa-v1",
                              "production", "production", "production", ["widgetkit"]),
    "watch_widget_internal": (("watchos",), WATCH_BUNDLE, "development", "djconnect-signed-app-tree-v1",
                              "sandbox", "development", "development", ["watch_smart_stack"]),
    "watch_widget_testflight": (("watchos",), WATCH_BUNDLE, "testflight", "sha256-ipa-v1",
                                "production", "production", "production", ["watch_smart_stack"]),
}


@dataclass(frozen=True)
class VerifiedProjectReleaseArtifacts:
    report_id: int
    role_id: int
    role_zip_sha256: str
    descriptors: tuple[str, ...]


@dataclass(frozen=True)
class StableControllerPolicy:
    workflow_id: int
    workflow_content_sha256: str
    verifier_revision: str
    environment: str
    profiles: tuple[str, ...] = INTERNAL_PROFILES
    private_activity_playback_reviewed: bool = False


@dataclass(frozen=True)
class IndependentControllerProof:
    # Produced only by an authenticated control-plane port, never an Actions
    # artifact, any caller/candidate input or a synthesized workflow success.
    controller_head_sha: str
    workflow_content_sha256: str
    verifier_revision: str
    sole_writer_job_id: int
    no_untrusted_execution_at_output: bool
    profiles: tuple[str, ...] = INTERNAL_PROFILES
    private_activity_playback_reviewed: bool = False


def _unique(values, predicate, reason):
    matches = [item for item in values if isinstance(item, dict) and predicate(item)]
    require(len(matches) == 1, reason)
    return matches[0]


def _validate_descriptor(raw, source_sha, now_ms, rule, extra_fields=frozenset()):
    require(isinstance(raw, str) and 1 <= len(raw) <= 4096, "invalid_project_release_descriptor")
    descriptor = decode(raw.encode("utf-8"))
    platform = descriptor.get("platform")
    platforms, bundle, distribution, fmt, apns, attest, signing, roles = rule
    require(isinstance(platform, str) and platform in platforms
            and set(descriptor) == DESCRIPTOR_FIELDS | extra_fields and canonical(descriptor).decode("ascii") == raw
            and type(descriptor["schema_version"]) is int and descriptor["schema_version"] == 1
            and descriptor["kind"] == "apple_project_push_release_v1"
            and descriptor["bundle_id"] == bundle and descriptor["artifact_format"] == fmt
            and descriptor["distribution"] == distribution and descriptor["apns_environment"] == apns
            and descriptor["app_attest_environment"] == attest and descriptor["app_attest_signing_shape"] == signing
            and descriptor["team_id"] == TEAM and fits(descriptor["build"], r"[1-9][0-9]{0,19}")
            and fits(source_sha, r"[a-f0-9]{40}") and descriptor["source_sha"] == source_sha
            and fits(descriptor["signed_artifact_sha256"], r"[a-f0-9]{64}")
            and fits(descriptor["signed_executable_sha256"], r"[a-f0-9]{64}")
            and descriptor["roles"] == roles
            and type(descriptor["expires_at_ms"]) is int and now_ms() < descriptor["expires_at_ms"] <= 2**53 - 1,
            "unsupported_project_release_projection")
    return descriptor


def validate_watch_moments_projection(raw, source_sha, *, profiles=TESTFLIGHT_NATIVE_WATCH_PROFILES, now_ms=lambda: time_ns() // 1_000_000):
    """Validate the exact sealed Watch host projection; not a recipient action.

    Existing native Watch sender registration/consent/actor fences are not
    replaced or qualified by signed static release evidence.
    """
    required = {"signed_capability", "signed_app_attest_environment_marker"}
    require(profiles in (INTERNAL_NATIVE_WATCH_PROFILES, TESTFLIGHT_NATIVE_WATCH_PROFILES),
            "unsupported_watch_moments_issuer")
    internal = profiles == INTERNAL_NATIVE_WATCH_PROFILES
    attest = "development" if internal else "production"
    descriptor = _validate_descriptor(raw, source_sha, now_ms, (
        ("watchos",), WATCH_BUNDLE, "development" if internal else "testflight",
        "djconnect-signed-app-tree-v1" if internal else "sha256-ipa-v1",
        "sandbox" if internal else "production", attest, attest, ["watch_moments"],
    ), required)
    require(descriptor["profile"] == profiles[0]
            and descriptor["signed_capability"] == WATCH_MOMENTS_CAPABILITY
            and descriptor["signed_app_attest_environment_marker"] == attest,
            "unproven_watch_native_moments_projection")
    return sha256(raw.encode("ascii"))


def check_transport(read, run_id, attempt, policy, verify_controller=None, *, writer_evidence=False, now_ms=lambda: time_ns() // 1_000_000):
    """Return redacted evidence only after independent exact code/exclusive writer proof.

    Missing authority is rejected before fetching any artifact. No runtime admits
    this result: private vetted wiring and cross-language integration are separate.
    """
    require(callable(verify_controller) and type(run_id) is int and type(attempt) is int
            and 0 < run_id < 10**20 and 0 < attempt < 10**10
            and fits(policy.workflow_content_sha256, r"[a-f0-9]{64}")
            and fits(policy.verifier_revision, r"[a-f0-9]{40}")
            and fits(policy.environment, r"[a-z0-9-]{1,60}")
            and policy.profiles in CONTROLLER_SCOPES and type(policy.private_activity_playback_reviewed) is bool,
            "missing_stable_controller_authority")
    root = f"repos/{REPOSITORY}"
    run_base = f"{root}/actions/runs/{run_id}"
    run = decode(read(run_base))
    require(run.get("id") == run_id and run.get("run_attempt") == attempt
            and run.get("path") in (CONTROLLER_PATH, f"{CONTROLLER_PATH}@{CONTROLLER_BRANCH}")
            and run.get("workflow_id") == policy.workflow_id and run.get("head_branch") == CONTROLLER_BRANCH
            and run.get("event") == "workflow_dispatch" and run.get("status") == "completed" and run.get("conclusion") == "success"
            and (run.get("repository") or {}).get("id") == REPOSITORY_ID
            and (run.get("head_repository") or {}).get("id") == REPOSITORY_ID
            and fits(run.get("head_sha"), r"[a-f0-9]{40}"), "untrusted_project_release_run")
    env = decode(read(f"{root}/environments/{policy.environment}"))
    branches = decode(read(f"{root}/environments/{policy.environment}/deployment-branch-policies"))
    rules = branches.get("branch_policies")
    require(env.get("name") == policy.environment
            and env.get("deployment_branch_policy") == {"protected_branches": False, "custom_branch_policies": True}
            and branches.get("total_count") == 1 and isinstance(rules, list) and len(rules) == 1
            and isinstance(rules[0], dict) and (rules[0].get("name"), rules[0].get("type")) == (CONTROLLER_BRANCH, "branch"),
            "untrusted_project_release_environment")
    jobs_doc = decode(read(f"{run_base}/attempts/{attempt}/jobs?per_page=100"))
    jobs = jobs_doc.get("jobs")
    require(isinstance(jobs, list) and len(jobs) == 1 and jobs_doc.get("total_count") == 1,
            "nonexclusive_project_release_jobs")
    job = _unique(jobs, lambda row: row.get("name") == SIGN_JOB, "missing_unique_project_release_job")
    require(type(job.get("id")) is int and job["id"] > 0 and job.get("run_id") == run_id
            and job.get("run_attempt", attempt) == attempt and job.get("head_sha") == run["head_sha"]
            and job.get("status") == "completed" and job.get("conclusion") == "success", "untrusted_project_release_job")

    proof = verify_controller(run_id, attempt, run["head_sha"], job["id"])
    require(type(proof) is IndependentControllerProof and proof.controller_head_sha == run["head_sha"]
            and proof.workflow_content_sha256 == policy.workflow_content_sha256
            and proof.verifier_revision == policy.verifier_revision and proof.sole_writer_job_id == job["id"]
            and proof.no_untrusted_execution_at_output is True and proof.profiles == policy.profiles
            and proof.private_activity_playback_reviewed is policy.private_activity_playback_reviewed, "unverified_exclusive_output_authority")

    index = decode(read(f"{run_base}/artifacts?per_page=100"))
    artifacts = index.get("artifacts")
    require(isinstance(artifacts, list) and len(artifacts) == 2 and index.get("total_count") == 2,
            "unexpected_project_release_artifacts")
    report_name = f"project-push-verification-{run_id}-{attempt}"
    roles_name = f"project-push-role-evidence-{run_id}-{attempt}"
    report_id, report = artifact_document(read, artifacts, report_name, f"{report_name}.json", run, expected_branch=CONTROLLER_BRANCH)
    roles_id, evidence = artifact_document(read, artifacts, roles_name, f"{roles_name}.json", run, expected_branch=CONTROLLER_BRANCH)
    role_meta = _unique(artifacts, lambda entry: entry.get("id") == roles_id, "missing_unique_redacted_artifact")
    require(report_id != roles_id and set(report) == COMMON | {
        "verifier_job_id", "role_evidence_artifact_id", "role_evidence_artifact_digest", "descriptor_digests"}
        and set(evidence) == COMMON | {"descriptors"}
        and report["kind"] == "project_push_redacted_verification_v1" and evidence["kind"] == "project_push_role_evidence_v1"
        and report["verifier_job_id"] == str(job["id"]) and report["role_evidence_artifact_id"] == str(roles_id)
        and report["role_evidence_artifact_digest"] == role_meta["digest"], "unbound_redacted_project_release_report")
    for record in (report, evidence):
        require(record["run_id"] == str(run_id) and record["run_attempt"] == str(attempt)
                and record["workflow_head_sha"] == run["head_sha"] and record["verifier_revision"] == policy.verifier_revision
                and fits(record["source_sha"], r"[a-f0-9]{40}") and record["source_sha"] == report["source_sha"],
                "unbound_project_release_coordinates")
    raw = evidence["descriptors"]
    scope_max = {INTERNAL_PROFILES: 2, TESTFLIGHT_PROFILES: 4, TESTFLIGHT_WATCH_PROFILES: 5,
                 TESTFLIGHT_NATIVE_WATCH_PROFILES: 1, MAC_WIDGET_PROFILES: 2, MOBILE_WIDGET_PROFILES: 4,
                 INTERNAL_WATCH_STACK_PROFILES: 5, INTERNAL_NATIVE_WATCH_PROFILES: 1, INTERNAL_PAIRED_WATCH_PROFILES: 4}
    require(isinstance(raw, list) and 1 <= len(raw) <= scope_max[policy.profiles]
            and all(isinstance(item, str) and 1 <= len(item) <= 4096 for item in raw)
            and raw == sorted(set(raw)), "invalid_project_release_descriptors")
    if policy.profiles in (TESTFLIGHT_NATIVE_WATCH_PROFILES, INTERNAL_NATIVE_WATCH_PROFILES):
        digest = validate_watch_moments_projection(raw[0], report["source_sha"], profiles=policy.profiles, now_ms=now_ms)
        require(report["descriptor_digests"] == [digest], "unbound_project_release_descriptors")
        _require_unchanged_run(read, run_base, run)
        validate_watch_moments_projection(raw[0], report["source_sha"], profiles=policy.profiles, now_ms=now_ms)
        return (VerifiedProjectReleaseArtifacts(report_id, roles_id, role_meta["digest"][7:], tuple(raw))
                if writer_evidence else (report_id, roles_id, tuple(raw)))
    hosts, widgets, watch = {}, {}, {}
    native_watch = None
    for item in raw:
        descriptor = decode(item.encode("utf-8"))
        platform, profile = descriptor.get("platform"), descriptor.get("profile")
        require(isinstance(profile, str) and profile in policy.profiles, "unsupported_project_release_projection")
        if profile == "watch_moments_internal":
            require(native_watch is None, "duplicate_project_release_platform")
            validate_watch_moments_projection(item, report["source_sha"], profiles=INTERNAL_NATIVE_WATCH_PROFILES, now_ms=now_ms)
            native_watch = descriptor
            continue
        extension_bundle = {"ios_widget_internal": WIDGET_BUNDLE, "ios_widget_testflight": WIDGET_BUNDLE, "watch_widget_testflight": WATCH_WIDGET_BUNDLE,
                            "watch_widget_internal": WATCH_WIDGET_BUNDLE, "macos_widget_internal": MAC_WIDGET_BUNDLE}.get(profile)
        target = watch if extension_bundle == WATCH_WIDGET_BUNDLE else widgets if extension_bundle else hosts
        rule = PROFILE_RULES[profile]
        fields = EXTENSION_FIELDS if extension_bundle else frozenset()
        if profile == "macos_widget_internal" and "mac_cdhash_sha256" in descriptor:
            require(fits(descriptor["mac_cdhash_sha256"], r"[a-f0-9]{64}"), "invalid_mac_code_directory")
            fields = {*fields, "mac_cdhash_sha256"}
        if PLAYBACK_SCOPE in descriptor:
            require(policy.private_activity_playback_reviewed and profile in ("ios_internal", "ios_testflight")
                    and descriptor[PLAYBACK_SCOPE] == PRIVATE_PLAYBACK,
                    "unsupported_project_activity_playback_scope")
            fields = {*fields, PLAYBACK_SCOPE}
            rule = (*rule[:-1], PLAYBACK_ALERTS)
        descriptor = _validate_descriptor(item, report["source_sha"], now_ms, rule, fields)
        require(platform not in target, "duplicate_project_release_platform")
        if extension_bundle:
            require(descriptor["extension_bundle_id"] == extension_bundle
                    and fits(descriptor["extension_executable_sha256"], r"[a-f0-9]{64}")
                    and descriptor["extension_executable_sha256"] != descriptor["signed_executable_sha256"],
                    "incorrect_project_release_extension")
        target[platform] = descriptor
    # iPhone and iPad can project the same universal signed artifact. Do not mix
    # Mac and iOS, or distinct signed sources/packages, under one report.
    require(bool(hosts) and ("macos" not in hosts or len(hosts) == 1), "mixed_project_release_family")
    mobile_digest = ("build", "source_sha", "signed_artifact_sha256", "signed_executable_sha256")
    if len(hosts) == 2:
        require(all(hosts["ios"].get(key) == hosts["ipados"].get(key) for key in mobile_digest + (PLAYBACK_SCOPE,)),
                "mixed_project_release_family")
    if policy.profiles in (INTERNAL_WATCH_STACK_PROFILES, INTERNAL_PAIRED_WATCH_PROFILES):
        # The Watch is embedded in the signed iPhone tree. An iPad descriptor
        # alone, or a separately qualified mobile widget, cannot attest it.
        require("ios" in hosts and "ios" in widgets and set(watch) == {"watchos"},
                "missing_internal_watch_companion")
    if policy.profiles == MOBILE_WIDGET_PROFILES:
        require(bool(widgets) and not watch, "missing_internal_widget_extension")
    if policy.profiles == MAC_WIDGET_PROFILES:
        require(set(hosts) == set(widgets) == {"macos"} and not watch, "unbound_mac_widget_host_and_extension")
    if widgets:
        require(widgets.keys() == hosts.keys()
                and all(all(hosts[platform][key] == widget[key] for key in mobile_digest + ("expires_at_ms",))
                        for platform, widget in widgets.items())
                and len({widget["extension_executable_sha256"] for widget in widgets.values()}) == 1,
                "unbound_project_release_extension")
    if watch:
        record = watch["watchos"]
        unique_digests = [record["signed_executable_sha256"], record["extension_executable_sha256"]]
        companion = hosts.get("ios")
        require(companion is not None
                and all(companion[key] == record[key] for key in ("build", "source_sha", "signed_artifact_sha256", "expires_at_ms"))
                and companion["signed_executable_sha256"] not in unique_digests
                and all(w["extension_executable_sha256"] not in unique_digests for w in widgets.values()),
                "unbound_watch_smart_stack_companion")
    if policy.profiles == INTERNAL_PAIRED_WATCH_PROFILES:
        stack = watch["watchos"]
        require(set(hosts) == {"ios"} and native_watch is not None
                and all(native_watch[key] == stack[key] for key in ("build", "source_sha", "expires_at_ms", "signed_executable_sha256"))
                and native_watch["signed_artifact_sha256"] != stack["signed_artifact_sha256"],
                "unbound_native_watch_moments_companion")
    require(report["descriptor_digests"] == sorted(sha256(item.encode("ascii")) for item in raw),
            "unbound_project_release_descriptors")
    _require_unchanged_run(read, run_base, run)
    descriptors = (*hosts.values(), *widgets.values(), *watch.values())
    if native_watch is not None:
        descriptors += (native_watch,)
    require(all(now_ms() < item["expires_at_ms"] for item in descriptors), "stale_project_release_descriptor")
    return (VerifiedProjectReleaseArtifacts(report_id, roles_id, role_meta["digest"][7:], tuple(raw))
                if writer_evidence else (report_id, roles_id, tuple(raw)))


def _require_unchanged_run(read, run_base, run):
    fresh = decode(read(run_base))
    require(all(fresh.get(key) == run.get(key) for key in ("id", "run_attempt", "path", "workflow_id", "head_sha",
                                                         "head_branch", "status", "conclusion")),
            "project_release_attempt_changed")

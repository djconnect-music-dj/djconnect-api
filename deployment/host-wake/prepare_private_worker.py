"""Build and check a closed Live Activity Worker without deploying it."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from verified_iphone_release import (
    ReleaseRejected, canonical, decode, export_verified_ipad_mini_release_assignment,
    export_verified_iphone_release_assignment,
    require, sha256,
)

API_REPOSITORY = "djconnect-music-dj/djconnect-api"
FINAL_WORKFLOW = ".github/workflows/post-merge-release-evidence.yml"
OPERATOR = Path("coordinator/host-app-wake-receiving/operator-consent")
SCHEMA = Path("migrations/0023_host_app_wake_receiving.sql")
SECRETS = (
    "DJCONNECT_RELAY_SECRET", "HOST_WAKE_CONSENT_ASSIGNMENT", "HOST_WAKE_CONSENT_INTENT_ASSIGNMENT",
    "HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT", "HOST_WAKE_DISPATCH_CONSENT_ASSIGNMENT",
)
CUSTODY_DIGESTS = (
    "provider_account_binding_sha256", "database_resource_binding_sha256", "database_schema_sha256",
    "managed_installation_binding_sha256", "operator_grant_readback_sha256", "role_scope_sha256",
    "core_installed_release_binding_sha256", "core_assignment_sha256", "api_assignment_sha256",
    "dispatch_consent_assignment_sha256",
    "callback_ingress_binding_sha256",
    "intent_ingress_binding_sha256", "core_verify_spki_sha256", "api_verify_spki_sha256",
    "rollback_binding_sha256", "signed_environment_receipt_sha256",
)


def git(source, *arguments):
    return subprocess.check_output(["git", "-C", str(source), *arguments], stderr=subprocess.DEVNULL).decode().strip()


def api_final_read(run_id):
    env = {key: value for key, value in os.environ.items() if key != "GH_DEBUG"}
    env["GH_PROMPT_DISABLED"] = "1"
    command = ["gh", "api", f"repos/{API_REPOSITORY}/actions/runs/{run_id}"]
    return subprocess.check_output(command, env=env, stderr=subprocess.DEVNULL, timeout=30)


def verify_api_final(candidate, run_id, read_final=api_final_read):
    require(bool(re.fullmatch(r"[a-f0-9]{40}", candidate)) and type(run_id) is int and run_id > 0,
            "invalid_api_source_or_final_run")
    run = decode(read_final(run_id))
    require(run.get("id") == run_id and run.get("head_sha") == candidate
            and run.get("head_branch") == "main" and run.get("event") == "workflow_run"
            and run.get("path") == FINAL_WORKFLOW
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and (run.get("repository") or {}).get("full_name") == API_REPOSITORY
            and (run.get("head_repository") or {}).get("full_name") == API_REPOSITORY,
            "api_final_not_verified")


def closed_worker_config(raw):
    config = decode(raw)
    name = "djc-host-wake-consent-operator"
    require(config.get("main") == "operator-worker.ts" and config.get("name") == name
            and config.get("workers_dev") is False and config.get("preview_urls") is False
            and config.get("routes") == [] and config.get("send_metrics") is False
            and config.get("compatibility_date") == "2026-08-22"
            and config.get("compatibility_flags") == ["nodejs_compat"]
            and config.get("durable_objects") == {"bindings": [
                {"name": "HOST_WAKE_CONSENT_QUEUE", "class_name": "HostWakeConsentJobQueue"}
            ]}
            and config.get("migrations") == [{"tag": "host-wake-consent-queue-v1",
                                             "new_sqlite_classes": ["HostWakeConsentJobQueue"]}]
            and config.get("services") == [{"binding": "HOST_WAKE_CONSENT_POLICY_PREPARER",
                                            "service": name, "entrypoint": "HostWakeConsentPolicyPreparer"}]
            and config.get("secrets") == {"required": list(SECRETS)}
            and set(config) == {"name", "main", "compatibility_date", "compatibility_flags", "workers_dev",
                                "preview_urls", "send_metrics", "routes", "durable_objects", "migrations",
                                "services", "secrets"},
            "private_worker_configuration_drift")
    return config


def build_private_worker(source, candidate, directory):
    require(git(source, "rev-parse", "HEAD") == candidate
            and git(source, "status", "--porcelain", "--untracked-files=normal") == "",
            "api_source_not_exact_clean_checkout")
    config_path = source / OPERATOR / "wrangler.closed.jsonc"
    raw = config_path.read_bytes()
    config = closed_worker_config(raw)
    require(not directory.exists() and directory.parent.is_dir() and not directory.is_relative_to(source),
            "private_artifact_requires_new_external_directory")
    directory.mkdir(mode=0o700)
    version = decode((source / "node_modules/wrangler/package.json").read_bytes()).get("version")
    lock = (source / "package-lock.json").read_bytes()
    locked = json.loads(lock)["packages"]["node_modules/wrangler"]["version"]
    require(version == locked, "private_worker_wrangler_lock_mismatch")
    with tempfile.TemporaryDirectory(dir=directory) as work:
        blocked = {"GH_TOKEN", "GITHUB_TOKEN", "GH_DEBUG", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY"}
        env = {key: value for key, value in os.environ.items() if key not in blocked}
        env.update(CLOUDFLARE_SEND_METRICS="false", WRANGLER_LOG_PATH=str(Path(work) / "wrangler.log"))
        subprocess.run(["node", str(source / "node_modules/wrangler/bin/wrangler.js"), "deploy",
                        "--dry-run", "--config", str(config_path), "--outdir", work],
                       cwd=source, env=env, capture_output=True, check=True, timeout=120)
        output = Path(work) / "operator-worker.js"
        module = re.sub(rb"(?m)^//# sourceMappingURL=.*\n?", b"", output.read_bytes())
        require(all(name in module for name in (b"HostWakeConsentOperator", b"HostWakeConsentJobQueue",
                                                b"HostWakeConsentPolicyPreparer")),
                "private_worker_exports_incomplete")
    config["main"] = "operator-worker.js"
    config_blob = canonical(config)
    (directory / "operator-worker.js").write_bytes(module)
    (directory / "wrangler.closed.json").write_bytes(config_blob)
    return {
        "source_sha": candidate, "bundle_sha256": sha256(module), "closed_config_sha256": sha256(config_blob),
        "source_config_sha256": sha256(raw), "lock_sha256": sha256(lock),
        "receiving_schema_sha256": sha256((source / SCHEMA).read_bytes()), "wrangler_version": version,
    }


def check_custody_metadata(readback, worker, release):
    require(set(readback) == {"schema_version", *CUSTODY_DIGESTS} and type(readback["schema_version"]) is int
            and readback["schema_version"] == 1
            and all(isinstance(readback[key], str) and re.fullmatch(r"[a-f0-9]{64}", readback[key])
                    and readback[key] != "0" * 64 for key in CUSTODY_DIGESTS),
            "protected_custody_readback_incomplete")
    require(readback["core_verify_spki_sha256"] != readback["api_verify_spki_sha256"]
            and readback["database_schema_sha256"] == worker["receiving_schema_sha256"]
            and readback["signed_environment_receipt_sha256"] == release["signed_environment_receipt_sha256"],
            "protected_custody_readback_mismatch")
    # This digest pins operator-supplied metadata. It does not vouch for
    # authority, substitute for live readback, or authorize deployment.
    return sha256(canonical(readback))


def prepare(source, candidate, final_run, directory, iphone_run=None, readback_path=None, *, ipad_mini_run=None):
    require(iphone_run is None or ipad_mini_run is None, "select_one_apple_host")
    verify_api_final(candidate, final_run)
    worker = build_private_worker(source, candidate, directory)
    missing = []
    release = None
    readback_digest = None
    if ipad_mini_run is None:
        release_name, run = "iphone", iphone_run
        export_release = export_verified_iphone_release_assignment
    else:
        release_name, run = "ipad_mini", ipad_mini_run
        export_release = export_verified_ipad_mini_release_assignment
    missing_release = f"successful_same_run_signed_and_physically_installed_{release_name}_release"
    if run is None:
        missing.append(missing_release)
    else:
        try:
            release = decode(export_release(run))
        except (ReleaseRejected, subprocess.SubprocessError, OSError):
            missing.append(missing_release)
    if readback_path is None:
        missing.extend(CUSTODY_DIGESTS)
    elif release is None:
        missing.append("protected_custody_readback_requires_verified_release")
    else:
        readback_digest = check_custody_metadata(decode(readback_path.read_bytes()), worker, release)
    value = {
        "schema_version": 1, "kind": "host_wake_private_worker_deployment_preparation",
        "api_repository": API_REPOSITORY, "api_final_run_id": final_run,
        "worker": worker, f"verified_{release_name}_release": release,
        "protected_custody_readback_sha256": readback_digest,
        "missing": missing, "status": "BLOCKED" if missing else "READY_FOR_PROTECTED_OWNER_REVIEW",
        "required_secret_names": SECRETS, "activation_allowed": False,
    }
    (directory / "prerequisites.json").write_bytes(canonical(value))
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-source", type=Path, required=True)
    parser.add_argument("--api-sha", required=True)
    parser.add_argument("--api-final-run", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    release = parser.add_mutually_exclusive_group()
    release.add_argument("--iphone-run", type=int)
    release.add_argument("--ipad-mini-run", type=int)
    parser.add_argument("--custody-readback", type=Path)
    arguments = parser.parse_args()
    try:
        decision = prepare(arguments.api_source.resolve(), arguments.api_sha, arguments.api_final_run,
                           arguments.output.resolve(), arguments.iphone_run, arguments.custody_readback,
                           ipad_mini_run=arguments.ipad_mini_run)
    except (ReleaseRejected, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        # CLI output intentionally excludes caller file contents and tool stderr.
        message = str(error) if isinstance(error, ReleaseRejected) else "private_worker_preflight_failed"
        print(json.dumps({"status": "BLOCKED", "error": message}), file=sys.stderr)
        return 2
    print(canonical(decision).decode())
    return 0 if not decision["missing"] else 3


if __name__ == "__main__":
    sys.exit(main())

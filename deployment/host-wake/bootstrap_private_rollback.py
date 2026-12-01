"""Install the exact deny-only rollback into the already created private Worker."""

import argparse
import base64
import os
from pathlib import Path
import subprocess

from consume_private_worker import CF_ID, CORE, ENVIRONMENT, SHA, UUID, fields, gh, matches, pinned_main, time_ms
from run_private_worker_deployment import CloudflareReader, CloudflareWriter, QUEUE, WORKER
from verified_iphone_release import ReleaseRejected, canonical, decode, require, sha256

APPROVAL_PATH = "docs/release/host-wake-private-worker/BOOTSTRAP_ROLLBACK.json"
MODULE = "operator-worker.js"
QUEUE_CLASS = "HostWakeConsentJobQueue"
MIGRATION = {"new_tag": "host-wake-consent-queue-v1", "new_sqlite_classes": [QUEUE_CLASS]}
QUEUE_BINDING = {"name": QUEUE, "type": "durable_object_namespace", "class_name": QUEUE_CLASS}


def approved(raw, source_sha, module, now):
    value = decode(raw)
    fields(value, {"schema_version", "kind", "source_sha", "worker", "account_id", "zones", "module_sha256", "approval"},
           "rollback_baseline_manifest_fields")
    decision = value["approval"]
    fields(decision, {"state", "transcript_sha256", "expires_at_ms"}, "rollback_baseline_approval_fields")
    zones = value["zones"]
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["kind"] == "host_wake_private_deny_only_baseline"
            and matches(SHA, source_sha) and value["source_sha"] == source_sha
            and value["worker"] == WORKER and matches(CF_ID, value["account_id"])
            and type(zones) is list and 0 < len(zones) <= 50 and all(matches(CF_ID, zone) for zone in zones)
            and zones == sorted(set(zones)) and 0 < len(module) <= 4096
            and value["module_sha256"] == sha256(module), "rollback_baseline_manifest_mismatch")
    transcript = {key: item for key, item in value.items() if key != "approval"}
    transcript["approval_expires_at_ms"] = decision["expires_at_ms"]
    require(decision["state"] == "APPROVED" and type(decision["expires_at_ms"]) is int
            and now < decision["expires_at_ms"]
            and sha256(canonical(transcript)) == decision["transcript_sha256"], "rollback_baseline_approval_missing")
    return value


def payload(module, digest):
    return {"main_module": MODULE, "compatibility_date": "2026-08-22", "compatibility_flags": ["nodejs_compat"],
            "annotations": {"workers/message": "DJConnect deny-only Live Activity rollback " + digest},
            "modules": [{"name": MODULE, "content_type": "application/javascript+module",
                         "content_base64": base64.b64encode(module).decode("ascii")}],
            "migrations": MIGRATION, "bindings": [QUEUE_BINDING]}


def provider_inventory(reader, expected_versions):
    versions, _ = reader.result(reader.worker + "/versions?per_page=2")
    deployments, _ = reader.result(reader.script + "/deployments?per_page=2")
    require(type(versions) is list and [row.get("id") for row in versions] == expected_versions
            and deployments.get("deployments") == [], "rollback_baseline_worker_not_empty")


def check_version(reader, version, required, active=False):
    actual, _ = reader.result(reader.worker + "/versions/" + version + "?include=modules")
    fields_available = ("id", "urls", "main_module", "modules", "compatibility_date", "compatibility_flags")
    expected = {key: required[key] for key in fields_available if key in required}
    expected.update(id=version, urls=[])
    require(all(actual.get(key) == value for key, value in expected.items())
            and (actual.get("annotations") or {}).get("workers/message") == required["annotations"]["workers/message"],
            "rollback_baseline_module_drift")
    bindings = actual.get("bindings")
    require(type(bindings) is list and len(bindings) == 1
            and all(bindings[0].get(key) == value for key, value in QUEUE_BINDING.items())
            and bindings[0].get("script_name") in (None, WORKER)
            and bindings[0].get("environment") in (None, "production")
            and bindings[0].get("dispatch_namespace") is None, "rollback_baseline_binding_drift")
    if active:
        require(actual.get("migration_tag") == MIGRATION["new_tag"]
                and matches(CF_ID, bindings[0].get("namespace_id")), "rollback_baseline_namespace_missing")


def publish(decision, module, reader, writer, fence):
    zones = decision["zones"]
    reader.closed(zones)
    provider_inventory(reader, [])
    fence()
    plan = payload(module, decision["module_sha256"])
    result, _ = writer.api.result(writer.api.worker + "/versions?deploy=false", plan)
    version = result.get("id")
    require(matches(UUID, version), "rollback_baseline_upload_unconfirmed")
    check_version(reader, version, plan)
    reader.closed(zones)
    fence()
    provider_inventory(reader, [version])
    deployed = writer.route(version, plan["annotations"]["workers/message"])
    require(reader.active() == deployed, "rollback_baseline_deployment_unconfirmed")
    reader.closed(zones)
    check_version(reader, version, plan, active=True)
    require(reader.active() == deployed, "rollback_baseline_deployment_unconfirmed")
    return deployed


def dispatch(args):
    base = Path(__file__).parent
    module = (base / "deny-only-worker.js").read_bytes()
    pinned_main(args.core_sha)
    raw = gh(f"repos/{CORE}/contents/{APPROVAL_PATH}?ref={args.core_sha}", raw=True)
    decision = approved(raw, args.source_sha, module, time_ms())
    protection = decode(gh(f"repos/djconnect-music-dj/djconnect-api/environments/{ENVIRONMENT}"))
    require(protection.get("name") == ENVIRONMENT
            and (protection.get("deployment_branch_policy") or {}).get("protected_branches") is True
            and any(rule.get("type") == "required_reviewers" and rule.get("reviewers")
                    for rule in protection.get("protection_rules", [])), "private_worker_environment_unprotected")
    read, write = (os.environ.pop(var, "") for var in (
        "HOST_WAKE_PRIVATE_CLOUDFLARE_READ_TOKEN", "HOST_WAKE_PRIVATE_CLOUDFLARE_API_TOKEN"))
    require(read and write and read != write, "private_worker_provider_custody_missing")

    def fence():
        pinned_main(args.core_sha)
        approved(raw, args.source_sha, module, time_ms())

    account = decision["account_id"]
    active = publish(decision, module, CloudflareReader(account, read), CloudflareWriter(account, write), fence)
    args.output.write_bytes(canonical({"schema_version": 1, "kind": "host_wake_private_deny_only_baseline_active",
        "worker": WORKER, "source_sha": args.source_sha, "core_manifest_sha": args.core_sha,
        "artifact_sha256": decision["module_sha256"], "deployment_id": active[0], "version_id": active[1],
        "public_dispatcher": False, "live_activity_delivery": False}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core_sha")
    parser.add_argument("source_sha")
    parser.add_argument("output", type=Path)
    try:
        dispatch(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error) if isinstance(error, ReleaseRejected) else "rollback_baseline_not_verified") from None

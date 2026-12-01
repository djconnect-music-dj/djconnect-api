"""Install the exact deny-only rollback into the already created private Worker."""

import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
from secrets import token_hex
import subprocess
from urllib.error import HTTPError

from consume_private_worker import CF_ID, CORE, ENVIRONMENT, SHA, UUID, fields, gh, matches, pinned_main, time_ms
from run_private_worker_deployment import CloudflareReader, CloudflareWriter, QUEUE, WORKER
from verified_iphone_release import ReleaseRejected, canonical, decode, require, sha256

APPROVAL_PATH = "docs/release/host-wake-private-worker/BOOTSTRAP_ROLLBACK.json"
MODULE = "operator-worker.js"
QUEUE_CLASS = "HostWakeConsentJobQueue"
MIGRATION = {"new_tag": "host-wake-consent-queue-v1", "new_sqlite_classes": [QUEUE_CLASS]}
QUEUE_BINDING = {"name": QUEUE, "type": "durable_object_namespace", "class_name": QUEUE_CLASS}


@contextmanager
def phase(name):
    """Keep remote diagnostics categorical and never show URLs or credentials."""
    try:
        yield
    except ReleaseRejected as error:
        raise ReleaseRejected(f"{name}: {error}") from None
    except HTTPError as error:
        provider_code = None
        try:
            with error:
                data = error.read(2049)
            if len(data) <= 2048:
                codes = json.loads(data).get("errors", ())
                provider_code = next((entry.get("code") for entry in codes
                                      if type(entry) is dict and type(entry.get("code")) is int
                                      and 0 < entry["code"] <= 999999), None)
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        suffix = "" if provider_code is None else f", provider code {provider_code}"
        raise ReleaseRejected(f"{name}: HTTP {error.code}{suffix}") from None
    except subprocess.SubprocessError:
        raise ReleaseRejected(f"{name}: GitHub read failed") from None
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise ReleaseRejected(f"{name}: response not verified") from None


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


def provider_inventory(reader):
    versions, _ = reader.result(reader.worker + "/versions?per_page=2")
    deployments, _ = reader.result(reader.script + "/deployments?per_page=2")
    require(versions == [] and deployments.get("deployments") == [], "rollback_baseline_worker_not_empty")


def check_version(reader, version, required):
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
    require(actual.get("migration_tag") == MIGRATION["new_tag"]
            and matches(CF_ID, bindings[0].get("namespace_id")), "rollback_baseline_namespace_missing")


def first_deployment_request(module, plan):
    # Initial Durable Object migrations apply with the first actual deploy.
    # A standalone version upload cannot bind the not-yet-created namespace.
    boundary = "djconnect-" + token_hex(16)
    metadata = {key: value for key, value in plan.items() if key != "modules"}
    part = plan["modules"][0]
    body = b"".join((
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
        "Content-Type: application/json\r\n\r\n".encode("ascii"),
        canonical(metadata),
        f"\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"{part['name']}\"; filename=\"{part['name']}\"\r\n"
        f"Content-Type: {part['content_type']}\r\n\r\n".encode("ascii"),
        module,
        f"\r\n--{boundary}--\r\n".encode("ascii"),
    ))
    return body, f"multipart/form-data; boundary={boundary}"


def publish(decision, module, reader, writer, fence):
    zones = decision["zones"]
    preflight(reader, zones)
    fence()
    plan = payload(module, decision["module_sha256"])
    with phase("cloudflare_first_script_deployment"):
        body, content_type = first_deployment_request(module, plan)
        result, _ = writer.api.result(writer.api.script, body, method="PUT", content_type=content_type)
        require(result.get("id") == WORKER and result.get("migration_tag") == MIGRATION["new_tag"],
                "rollback_baseline_first_deployment_unconfirmed")
    with phase("cloudflare_active_version_readback"):
        deployed = reader.active()
        reader.closed(zones)
        check_version(reader, deployed[1], plan)
        require(reader.active() == deployed, "rollback_baseline_deployment_unconfirmed")
    return deployed


def preflight(reader, zones):
    with phase("cloudflare_closed_worker_readback"):
        reader.closed(zones)
    with phase("cloudflare_empty_worker_inventory"):
        provider_inventory(reader)


def dispatch(args):
    base = Path(__file__).parent
    module = (base / "deny-only-worker.js").read_bytes()
    with phase("github_core_main_and_approval"):
        pinned_main(args.core_sha)
        raw = gh(f"repos/{CORE}/contents/{APPROVAL_PATH}?ref={args.core_sha}", raw=True)
        decision = approved(raw, args.source_sha, module, time_ms())
    with phase("github_environment_protection"):
        protection = decode(gh(f"repos/djconnect-music-dj/djconnect-api/environments/{ENVIRONMENT}"))
    require(protection.get("name") == ENVIRONMENT
            and (protection.get("deployment_branch_policy") or {}).get("protected_branches") is True
            and any(rule.get("type") == "required_reviewers" and rule.get("reviewers")
                    for rule in protection.get("protection_rules", [])), "private_worker_environment_unprotected")
    read, write = (os.environ.pop(var, "") for var in (
        "HOST_WAKE_PRIVATE_CLOUDFLARE_READ_TOKEN", "HOST_WAKE_PRIVATE_CLOUDFLARE_API_TOKEN"))
    require(read, "private_worker_provider_reader_missing")

    account = decision["account_id"]
    reader = CloudflareReader(account, read)
    if args.verify_only:
        preflight(reader, decision["zones"])
        print("Closed private Worker and empty deployment inventory verified. No changes were made.")
        return

    require(write and read != write, "private_worker_provider_writer_missing")

    def fence():
        with phase("github_approval_before_effect"):
            pinned_main(args.core_sha)
            approved(raw, args.source_sha, module, time_ms())

    active = publish(decision, module, reader, CloudflareWriter(account, write), fence)
    args.output.write_bytes(canonical({"schema_version": 1, "kind": "host_wake_private_deny_only_baseline_active",
        "worker": WORKER, "source_sha": args.source_sha, "core_manifest_sha": args.core_sha,
        "artifact_sha256": decision["module_sha256"], "deployment_id": active[0], "version_id": active[1],
        "public_dispatcher": False, "live_activity_delivery": False}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core_sha")
    parser.add_argument("source_sha")
    parser.add_argument("output", type=Path)
    parser.add_argument("--verify-only", action="store_true", help="Check the protected provider read path only.")
    try:
        dispatch(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error) if isinstance(error, ReleaseRejected) else "rollback_baseline_not_verified") from None

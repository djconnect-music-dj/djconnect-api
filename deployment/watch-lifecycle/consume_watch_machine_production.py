"""Consume exact protected GitHub evidence only. This module has no Cloudflare effect port."""
from hashlib import sha256
from io import BytesIO
import argparse
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import subprocess
import sys
import time
from zipfile import BadZipFile, ZipFile

RELAY = "djconnect-music-dj/djconnect-api"
RELAY_ID = 1275206655
CORE = "djconnect-music-dj/djconnect"
CORE_ID = 1258575431
MANIFEST = "docs/release/watch-machine-production/OPERATIONAL_MANIFEST.json"
WORKFLOW = ".github/workflows/watch-machine-production.yml"
BUILDER = ".github/workflows/integrated-relay-release-artifact.yml"
FINAL = ".github/workflows/post-merge-release-evidence.yml"
ENVIRONMENT = "watch-machine-production"
ARTIFACT_MEMBER = "integrated-relay-release.tar.gz"
INTEGRATED_EVIDENCE_MEMBER = "integrated-relay-release-evidence.json"
INTEGRATED_RUNTIME_MEMBERS = frozenset({"relay-api.mjs", "watch-machine-broker.mjs", "watch-machine-edge.mjs",
                                        "watch-machine-authority.mjs", "integrated-bindings.json"})
CLOSED_BINDINGS = {"schema_version":1,"kind":"combined_relay_closed_bindings_v1",
    "activation_allowed":False,"routes":[],"public_fallback":False,"provider_egress":False,
    "required_workloads":["api","catalog_writer","watch_authority","watch_broker","watch_edge"]}
RECEIPT_MEMBER = "watch-machine-inventory.json"
CHANNELS = ["ask_dj", "live_activity", "moments", "watch_smart_stack", "widgetkit"]
DIGEST = r"[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
DECIMAL = r"[1-9][0-9]{0,18}"
MAX_EVIDENCE = 128 * 1024
MAX_BUNDLE = 32 * 1024 * 1024
MAX_LEASE = 24 * 60 * 60 * 1000


class Denied(ValueError):
    """Fixed redacted reason, safe to show in workflow logs."""


def need(allowed, reason):
    if not allowed:
        raise Denied(reason)


def is_match(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def fields(obj, names, cause):
    need(type(obj) is dict and set(obj) == set(names.split()), cause)


def bounded_integer(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


def decode(raw):
    def pairs(items):
        result = dict(items)
        need(len(result) == len(items), "duplicate_evidence_field")
        return result

    def reject_constant(_value):
        raise Denied("invalid_json_evidence")

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise Denied("invalid_json_evidence") from None


def authenticated_gh(route, *, limit=MAX_EVIDENCE, raw=False):
    """GitHub read-only transport; callers use only fixed validated path parts."""
    with subprocess.Popen(["gh", "api", "--hostname", "github.com", "--method", "GET",
                           "-H", "Accept: " + ("application/vnd.github.raw+json" if raw else "application/vnd.github+json"),
                           route], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as command:
        data = command.stdout.read(limit + 1)
        if len(data) > limit:
            command.kill()
            raise Denied("github_evidence_size_limit")
        need(command.wait(timeout=45) == 0 and bool(data), "github_evidence_missing_or_unreadable")
        return data


def parsed(transport, path):
    return decode(transport(path))


def exact_locator(value, pattern, error):
    need(is_match(pattern, value), error)
    return value


def check_repository(gh, repo, identifier):
    value = parsed(gh, f"/repositories/{identifier}")
    need(value.get("id") == identifier and value.get("full_name") == repo, "canonical_repository_identity")


def manifest(gh, *, core_sha, expected_digest, artifact_id, now):
    exact_locator(core_sha, COMMIT, "invalid_core_manifest_sha")
    exact_locator(expected_digest, DIGEST, "invalid_core_manifest_digest")
    exact_locator(artifact_id, DECIMAL, "invalid_integrated_artifact_id")
    check_repository(gh, CORE, CORE_ID)
    branch = parsed(gh, f"/repos/{CORE}/branches/main")
    need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha") == core_sha,
         "approved_core_manifest_not_current_or_protected")
    raw = gh(f"/repos/{CORE}/contents/{MANIFEST}?ref={core_sha}", raw=True)
    need(digest(raw) == expected_digest, "operational_manifest_digest_mismatch")
    value = decode(raw)
    fields(value, "schema_version kind release_scope channels release_profile manifest_id relay rollback_digest custody_metadata_digest approval",
           "operational_manifest_fields")
    need(type(value["schema_version"]) is int and value["schema_version"] == 1
         and value["kind"] == "watch_machine_combined_production_release"
         and value["release_scope"] == "ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE"
         and value["release_profile"] == "INTERNAL_RELEASE" and value["channels"] == CHANNELS
         and is_match(r"release-[a-zA-Z0-9._-]{1,140}", value["manifest_id"])
         and all(is_match(DIGEST, value[k]) and value[k] != "0"*64 for k in ("rollback_digest", "custody_metadata_digest")),
         "operational_manifest_scope")
    a = value["approval"]
    fields(a, "state transcript_sha256 expires_at_ms", "missing_exact_owner_approval")
    signed = {k:v for k,v in value.items() if k != "approval"} | {"approval_expires_at_ms":a["expires_at_ms"]}
    need(a["state"] == "APPROVED" and bounded_integer(a["expires_at_ms"], now+1, now+MAX_LEASE)
         and a["transcript_sha256"] == digest(canonical(signed)), "missing_exact_owner_approval")
    r = value["relay"]
    fields(r, "source_sha artifact_id artifact_zip_sha256 artifact_runnable_sha256 final_run_id final_run_attempt builder_run_id builder_run_attempt builder_workflow_sha builder_workflow_blob",
           "integrated_release_binding_fields")
    need(artifact_id == r["artifact_id"] and r["final_run_id"] != r["builder_run_id"]
         and all(is_match(COMMIT,r[k]) for k in ("source_sha","builder_workflow_sha","builder_workflow_blob"))
         and all(is_match(DIGEST,r[k]) for k in ("artifact_zip_sha256","artifact_runnable_sha256"))
         and all(is_match(DECIMAL,r[k]) for k in ("final_run_id","final_run_attempt","builder_run_id","builder_run_attempt")),
         "integrated_release_binding_invalid")
    return value


def check_run(gh, run_id, attempt, *, path, sha, event):
    exact_locator(run_id, DECIMAL, "invalid_run")
    exact_locator(attempt, DECIMAL, "invalid_run_attempt")
    run = parsed(gh, f"/repos/{RELAY}/actions/runs/{run_id}/attempts/{attempt}")
    need(run.get("id") == int(run_id) and run.get("run_attempt") == int(attempt)
         and run.get("path") == path and run.get("head_branch") == "main" and run.get("head_sha") == sha
         and run.get("event") == event and run.get("status") == "completed" and run.get("conclusion") == "success"
         and (run.get("head_repository") or {}).get("id") == RELAY_ID, "protected_run_unqualified")
    return run


def member(raw, name, maximum):
    try:
        with ZipFile(BytesIO(raw)) as archive:
            rows = archive.infolist()
            need(len(rows) == 1, "unexpected_artifact_members")
            item = rows[0]
            need(item.filename == name and not item.is_dir() and not item.flag_bits & 1
                 and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                 and 0 < item.file_size <= maximum, "unexpected_artifact_members")
            with archive.open(item) as f:
                data = f.read(maximum+1)
                need(len(data) == item.file_size, "artifact_member_size")
                return data
    except (BadZipFile, RuntimeError, OSError, NotImplementedError):
        raise Denied("artifact_archive_invalid") from None


def read_artifact(gh, artifact_id, expected_name, run_id, run_sha, zip_digest, member_name, maximum):
    exact_locator(artifact_id, DECIMAL, "invalid_artifact_id")
    path = f"/repos/{RELAY}/actions/artifacts/{artifact_id}"
    row = parsed(gh, path)
    run = row.get("workflow_run") or {}
    need(row.get("id") == int(artifact_id) and row.get("name") == expected_name
         and row.get("expired") is False and row.get("digest") == "sha256:"+zip_digest
         and run.get("id") == int(run_id) and run.get("head_sha") == run_sha
         and run.get("head_repository_id") == RELAY_ID and bounded_integer(row.get("size_in_bytes"),1,maximum),
         "immutable_artifact_unqualified")
    raw = gh(path+"/zip", limit=maximum)
    need(digest(raw) == zip_digest, "immutable_artifact_digest_mismatch")
    return member(raw, member_name, maximum)


def check_integrated_artifact(package, relay):
    """Prospective combined-builder contract; reject today's closed artifacts."""
    evidence_name = INTEGRATED_EVIDENCE_MEMBER
    members = set()
    measured = {}
    proof = None
    unpacked = 0
    try:
        with tarfile.open(fileobj=BytesIO(package), mode="r|gz") as archive:
            for index, item in enumerate(archive):
                need(index < 64 and item.isfile() and is_match(r"[a-z0-9][a-z0-9._-]{0,100}",item.name)
                     and item.name not in members and 0 < item.size <= MAX_BUNDLE,
                     "integrated_package_member_invalid")
                members.add(item.name)
                unpacked += item.size
                need(unpacked <= MAX_BUNDLE, "integrated_package_expansion_limit")
                if item.name == evidence_name:
                    need(item.size <= MAX_EVIDENCE, "integrated_package_evidence_limit")
                    with archive.extractfile(item) as f:
                        proof = decode(f.read())
                elif item.name == "integrated-bindings.json":
                    need(item.size <= MAX_EVIDENCE, "integrated_bindings_size_limit")
                    with archive.extractfile(item) as f:
                        data = f.read()
                    need(data == canonical(CLOSED_BINDINGS), "integrated_bindings_not_closed")
                    measured[item.name] = digest(data)
                elif item.name in INTEGRATED_RUNTIME_MEMBERS:
                    h = sha256()
                    with archive.extractfile(item) as f:
                        while data := f.read(64 * 1024):
                            h.update(data)
                    measured[item.name] = h.hexdigest()
    except (OSError, EOFError, tarfile.TarError):
        raise Denied("integrated_package_invalid") from None
    expected = {"schema_version":1,"kind":"combined_relay_protected_production_candidate_v1",
                   "release_scope":"ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE","channels":CHANNELS,
                   "source_sha":relay["source_sha"],"final_run_id":relay["final_run_id"],
                   "final_run_attempt":relay["final_run_attempt"],"builder_run_id":relay["builder_run_id"],
                   "builder_run_attempt":relay["builder_run_attempt"],"activation_allowed":False,
                   "member_sha256":measured}
    need(members == INTEGRATED_RUNTIME_MEMBERS | {evidence_name} and
         type(proof) is dict and canonical(proof) == canonical(expected),
         "combined_production_builder_evidence_unavailable")


def inventory(gh, *, core_sha, manifest_digest, artifact_id, workflow_sha, own_run, own_attempt, now):
    exact_locator(workflow_sha, COMMIT, "invalid_consumer_workflow")
    exact_locator(own_run, DECIMAL, "invalid_consumer_run")
    exact_locator(own_attempt, DECIMAL, "invalid_consumer_attempt")
    check_repository(gh, RELAY, RELAY_ID)
    m = manifest(gh,core_sha=core_sha,expected_digest=manifest_digest,artifact_id=artifact_id,now=now)
    r = m["relay"]
    branch = parsed(gh,f"/repos/{RELAY}/branches/main")
    need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha") == r["source_sha"],
         "relay_source_not_current_or_protected")
    check_run(gh,r["final_run_id"],r["final_run_attempt"],path=FINAL,sha=r["source_sha"],event="workflow_run")
    check_run(gh,r["builder_run_id"],r["builder_run_attempt"],path=BUILDER,sha=r["source_sha"],event="workflow_run")
    need(r["builder_workflow_sha"] == r["source_sha"] and
         parsed(gh,f"/repos/{RELAY}/contents/{BUILDER}?ref={r['builder_workflow_sha']}").get("sha")
         == r["builder_workflow_blob"], "integrated_builder_workflow_blob")
    package = read_artifact(gh,artifact_id,f"integrated-relay-production-{r['source_sha']}-{r['builder_run_attempt']}",
                            r["builder_run_id"],r["source_sha"],r["artifact_zip_sha256"],ARTIFACT_MEMBER,MAX_BUNDLE)
    need(digest(package) == r["artifact_runnable_sha256"], "integrated_runnable_digest_mismatch")
    check_integrated_artifact(package,r)
    return {"schema_version":1,"kind":"watch_machine_exact_git_evidence_inventory_v1", "manifest_id":m["manifest_id"],
            "core_manifest_sha":core_sha,"manifest_sha256":manifest_digest,
            "relay":r,"environment":ENVIRONMENT,"consumer_workflow_sha":workflow_sha,"inventory_run_id":own_run,
            "inventory_run_attempt":own_attempt,"rollback_digest":m["rollback_digest"],
            "custody_metadata_digest":m["custody_metadata_digest"],"expires_at_ms":m["approval"]["expires_at_ms"],
            "provider_inventory_verified":False,"activation_allowed":False,
            "next_gate":"PROTECTED_PRODUCTION_CUSTODY_ADAPTER_UNAVAILABLE"}


def recognize_prior_receipt(gh, fresh, *, receipt_id, receipt_digest, inventory_run, inventory_attempt):
    exact_locator(receipt_digest,DIGEST,"invalid_inventory_artifact_digest")
    previous = check_run(gh,inventory_run,inventory_attempt,path=WORKFLOW,sha=fresh["consumer_workflow_sha"],event="workflow_dispatch")
    need(previous.get("workflow_id") == parsed(gh,f"/repos/{RELAY}/actions/workflows/watch-machine-production.yml").get("id"),
         "inventory_workflow_identity")
    raw = read_artifact(gh,receipt_id,f"watch-machine-inventory-{inventory_run}-{inventory_attempt}",
                        inventory_run,fresh["consumer_workflow_sha"],receipt_digest,RECEIPT_MEMBER,MAX_EVIDENCE)
    expected = fresh | {"inventory_run_id":inventory_run,"inventory_run_attempt":inventory_attempt}
    need(raw == canonical(expected)+b"\n", "inventory_receipt_unbound")


def activate_or_stage(gh, fresh, *, phase, receipt_id, receipt_digest, inventory_run, inventory_attempt):
    need(phase in ("private-stage","activate"), "unknown_protected_phase")
    recognize_prior_receipt(gh,fresh,receipt_id=receipt_id,receipt_digest=receipt_digest,
                            inventory_run=inventory_run,inventory_attempt=inventory_attempt)
    # No approved provider adapter in this revision. Do not mark this genuine
    # GitHub inventory as actual encrypted production readback, create private
    # versions, or assume deploy/activation permission.
    raise Denied("PROTECTED_PRODUCTION_CUSTODY_ADAPTER_UNAVAILABLE")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("inventory","private-stage","activate"), required=True)
    parser.add_argument("--core-sha", required=True)
    parser.add_argument("--manifest-digest", required=True)
    parser.add_argument("--artifact-id", required=True)
    parser.add_argument("--receipt-id", default="")
    parser.add_argument("--receipt-digest", default="")
    parser.add_argument("--inventory-run", default="")
    parser.add_argument("--inventory-attempt", default="")
    parser.add_argument("--output", type=Path)
    p = parser.parse_args()
    try:
        need(os.environ.get("GITHUB_REPOSITORY") == RELAY and os.environ.get("GITHUB_REPOSITORY_ID") == str(RELAY_ID)
             and os.environ.get("GITHUB_REF") == "refs/heads/main" and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch",
             "protected_dispatch_identity")
        chosen = (p.receipt_id,p.receipt_digest,p.inventory_run,p.inventory_attempt)
        need((p.phase == "inventory" and not any(chosen) and p.output is not None)
             or (p.phase != "inventory" and all(chosen) and p.output is None), "phase_inputs_unbound")
        r = inventory(authenticated_gh,core_sha=p.core_sha,manifest_digest=p.manifest_digest,artifact_id=p.artifact_id,
                      workflow_sha=os.environ.get("GITHUB_WORKFLOW_SHA"),own_run=os.environ.get("GITHUB_RUN_ID"),
                      own_attempt=os.environ.get("GITHUB_RUN_ATTEMPT"),now=time.time_ns()//1_000_000)
        if p.phase == "inventory":
            with p.output.open("xb") as f:
                f.write(canonical(r)+b"\n")
        else:
            activate_or_stage(authenticated_gh,r,phase=p.phase,receipt_id=p.receipt_id,receipt_digest=p.receipt_digest,
                              inventory_run=p.inventory_run,inventory_attempt=p.inventory_attempt)
    except Denied as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        print("PROTECTED_GITHUB_EVIDENCE_UNAVAILABLE", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

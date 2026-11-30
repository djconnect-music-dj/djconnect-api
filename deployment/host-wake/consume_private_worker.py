"""Verify an approved private Worker release and materialize its exact inputs."""

import argparse
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile
import time
import zipfile

from prepare_private_worker import API_REPOSITORY, FINAL_WORKFLOW, check_custody_metadata, closed_worker_config
from verified_iphone_release import (
    ReleaseRejected, canonical, decode, export_verified_ipad_mini_release_assignment,
    export_verified_iphone_release_assignment, require, sha256,
)

CORE = "djconnect-music-dj/djconnect"
CORE_ID = 1258575431
API_ID = 1275206655
ENVIRONMENT = "host-wake-private-workers-production"
WORKER = "djc-host-wake-consent-operator"
ARTIFACT_WORKFLOW = ".github/workflows/host-wake-private-worker-artifact.yml"
RELEASE_ROOT = "docs/release/host-wake-private-worker"
MANIFEST_PATH = RELEASE_ROOT + "/OPERATIONAL_MANIFEST.json"
RUNTIME_PATH = RELEASE_ROOT + "/ha-dev-runtime-readback.json"
CUSTODY_PATH = RELEASE_ROOT + "/custody-readback.json"
MAX_ARTIFACT = 2 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")
CF_ID = re.compile(r"[0-9a-f]{32}")
RUN = re.compile(r"[1-9][0-9]{0,18}")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
APPLE_RELEASE_READERS = {
    "iphone": export_verified_iphone_release_assignment,
    "ipad-mini": export_verified_ipad_mini_release_assignment,
}

READBACK_FIELDS = {
    "core_artifact_sha256", "runtime_tree_sha256", "core_assignment_sha256",
    "signed_installation_assignment_sha256", "intent_ingress_binding_sha256",
    "callback_ingress_binding_sha256", "role_scope_sha256", "operator_grant_readback_sha256",
    "core_verify_spki_sha256", "api_verify_spki_sha256",
}

def time_ms():
    return time.time_ns() // 1_000_000


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def fields(value, expected, code):
    require(type(value) is dict and set(value) == set(expected), code)


def fresh(decision, now):
    a = decision["approval"]
    until = decision["runtime"]["expires_at_ms"]
    require(type(now) is int and type(a["expires_at_ms"]) is int and type(until) is int
            and now < min(a["expires_at_ms"], until), "private_worker_approval_expired")


def manifest(raw, artifact_id, now):
    m = decode(raw)
    fields(m, {"schema_version","kind","source","provider","apple_release","runtime","custody","approval"},
           "private_worker_manifest_fields")
    require(type(m["schema_version"]) is int and m["schema_version"] == 1
            and m["kind"] == "host_wake_private_worker_version_deployment", "private_worker_manifest_kind")
    source, provider, apple, runtime, custody, approval = (
        m[key] for key in ("source","provider","apple_release","runtime","custody","approval"))
    fields(source, {"repository","sha","artifact_id","evidence_artifact_id","archive_sha256","artifact_run_id",
                    "final_run_id"}, "private_worker_source_fields")
    require(source["repository"] == API_REPOSITORY and source["artifact_id"] == artifact_id
            and all(matches(RUN, source[f]) for f in ("artifact_id","evidence_artifact_id","artifact_run_id","final_run_id"))
            and source["artifact_id"] != source["evidence_artifact_id"] and matches(SHA, source["sha"])
            and matches(HEX, source["archive_sha256"]), "private_worker_source_selection")
    fields(provider, {"worker","account_id","database_id","database_name","zone_ids","version_config_sha256",
                      "rollback_deployment_id","rollback_version_id","rollback_worker_sha256","public_dispatcher"},
           "private_worker_provider_fields")
    zones = provider["zone_ids"]
    require(provider["worker"] == WORKER and provider["database_name"] == "djconnect_api"
            and matches(CF_ID, provider["account_id"]) and matches(UUID, provider["database_id"])
            and all(matches(UUID, provider[f]) for f in ("rollback_deployment_id","rollback_version_id"))
            and all(matches(HEX, provider[f]) for f in ("version_config_sha256","rollback_worker_sha256"))
            and provider["public_dispatcher"] is False
            and type(zones) is list and 0 < len(zones) <= 50 and all(matches(CF_ID, zone) for zone in zones)
            and zones == sorted(set(zones)), "private_worker_provider_selection")
    fields(apple, {"target_device","run_id","release_assignment_sha256"}, "private_worker_apple_release_fields")
    fields(runtime, {"document_sha256","core_source_sha","core_final_run_id","expires_at_ms"},
           "private_worker_runtime_fields")
    fields(custody, {"document_sha256"}, "private_worker_custody_fields")
    fields(approval, {"state","transcript_sha256","expires_at_ms"}, "private_worker_approval_fields")
    require(isinstance(apple["target_device"], str) and apple["target_device"] in APPLE_RELEASE_READERS
            and matches(RUN, apple["run_id"]) and matches(HEX, apple["release_assignment_sha256"])
            and matches(SHA, runtime["core_source_sha"]) and matches(RUN, runtime["core_final_run_id"])
            and matches(HEX, runtime["document_sha256"]) and matches(HEX, custody["document_sha256"]),
            "private_worker_evidence_selection")
    signed_scope = {key: value for key, value in m.items() if key != "approval"}
    signed_scope["approval_expires_at_ms"] = approval["expires_at_ms"]
    require(approval["state"] == "APPROVED" and sha256(canonical(signed_scope)) == approval["transcript_sha256"],
            "private_worker_approval_missing")
    fresh(m, now)
    return m


def runtime_readback(raw, decision, now):
    m = decision["runtime"]
    require(sha256(raw) == m["document_sha256"], "private_worker_runtime_digest")
    value = decode(raw)
    fields(value, {"schema_version","kind","target","core_source_sha","observed_at_ms","expires_at_ms",*READBACK_FIELDS},
           "private_worker_runtime_readback_fields")
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["kind"] == "host_wake_ha_dev_runtime_readback" and value["target"] == "ha-dev"
            and value["core_source_sha"] == m["core_source_sha"]
            and type(value["observed_at_ms"]) is int and type(value["expires_at_ms"]) is int
            and 0 < value["observed_at_ms"] <= now < value["expires_at_ms"] == m["expires_at_ms"]
            and all(matches(HEX, value[f]) and value[f] != "0"*64 for f in READBACK_FIELDS)
            and value["core_verify_spki_sha256"] != value["api_verify_spki_sha256"],
            "private_worker_runtime_unavailable")
    return value


def zip_member(raw, name, digest):
    require(0 < len(raw) <= MAX_ARTIFACT and digest == "sha256:" + sha256(raw),
            "private_worker_outer_digest")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(archive.namelist() == [name] and 0 < archive.getinfo(name).file_size <= MAX_ARTIFACT,
                "private_worker_zip_contents")
        return archive.read(name)


def package(archive, evidence_raw, decision):
    source = decision["source"]
    digest = source["archive_sha256"]
    require(sha256(archive) == digest, "private_worker_archive_sha")
    evidence = decode(evidence_raw)
    require(evidence == {"schema_version":1,"kind":"host_wake_private_worker_artifact",
                         "repository":API_REPOSITORY,"source_sha":source["sha"],
                         "final_run_id":source["final_run_id"],"artifact_id":source["artifact_id"],
                         "artifact_sha256":digest,"activation_allowed":False},
            "private_worker_artifact_evidence")
    names = {"operator-worker.js","wrangler.closed.json","prerequisites.json"}
    content = {}
    with tarfile.open(fileobj=io.BytesIO(archive),mode="r:gz") as packed:
        for member in packed:
            require(member.isfile() and member.name in names and member.name not in content
                    and 0 < member.size <= MAX_ARTIFACT, "private_worker_archive_contents")
            content[member.name] = packed.extractfile(member).read()
    require(set(content) == names, "private_worker_archive_contents")
    worker = content["operator-worker.js"]
    config_raw = content["wrangler.closed.json"]
    report = decode(content["prerequisites.json"])
    require(report.get("activation_allowed") is False and report.get("status") == "BLOCKED"
            and report.get("api_final_run_id") == int(source["final_run_id"])
            and report.get("verified_iphone_release") is None
            and report.get("protected_custody_readback_sha256") is None, "private_worker_package_report")
    p = report["worker"]
    require(p.get("source_sha") == source["sha"] and p.get("bundle_sha256") == sha256(worker)
            and p.get("closed_config_sha256") == sha256(config_raw)
            and matches(HEX, p.get("receiving_schema_sha256"))
            and isinstance(p.get("wrangler_version"), str), "private_worker_bundle_hash")
    config = decode(config_raw)
    require(config.get("main") == "operator-worker.js", "private_worker_module_name")
    closed_worker_config(canonical({**config, "main":"operator-worker.ts"}))
    provider = decision["provider"]
    config.update(no_bundle=True, account_id=provider["account_id"], d1_databases=[{
        "binding":"DB","database_id":provider["database_id"],"database_name":provider["database_name"]
    }])
    ready = canonical(config)
    require(sha256(ready) == provider["version_config_sha256"], "private_worker_version_config")
    return worker, ready, p


def check_run(value, repo_id, run_id, sha, path, event="workflow_run"):
    require(value.get("id") == int(run_id) and value.get("head_sha") == sha
            and value.get("head_branch") == "main" and value.get("path") == path
            and value.get("event") == event and value.get("status") == "completed" and value.get("conclusion") == "success"
            and (value.get("repository") or {}).get("id") == repo_id
            and (value.get("head_repository") or {}).get("id") == repo_id,
            "private_worker_provenance_not_verified")


def gh(path, raw=False):
    require(os.environ.get("GH_TOKEN"), "private_worker_evidence_credential_missing")
    env = {k:v for k,v in os.environ.items() if k != "GH_DEBUG"}
    args = ["gh","api",path]
    if raw:
        args += ["-H","Accept: application/vnd.github.raw+json"]
    return subprocess.check_output(args,env=env,stderr=subprocess.DEVNULL,timeout=30)


def pinned_main(core_sha):
    require(matches(SHA, core_sha) and decode(gh(f"repositories/{CORE_ID}")).get("full_name") == CORE
            and decode(gh(f"repos/{CORE}/git/ref/heads/main"))["object"]["sha"] == core_sha,
            "private_worker_core_main_changed")


def artifact(source, key, prefix, filename):
    ident = source[key]
    base = f"repos/{API_REPOSITORY}/actions/artifacts/{ident}"
    a = decode(gh(base))
    require(a.get("id") == int(ident) and a.get("expired") is False
            and a.get("name") == prefix + source["sha"]
            and (a.get("workflow_run") or {}).get("id") == int(source["artifact_run_id"]),
            "private_worker_artifact_identity")
    return zip_member(gh(base+"/zip"), filename, a.get("digest"))


def stage(core_sha, artifact_id, out):
    pinned_main(core_sha)
    env = decode(gh(f"repos/{API_REPOSITORY}/environments/{ENVIRONMENT}"))
    require(env.get("name") == ENVIRONMENT
            and (env.get("deployment_branch_policy") or {}).get("protected_branches") is True
            and any(rule.get("type") == "required_reviewers" and rule.get("reviewers")
                    for rule in env.get("protection_rules", [])), "private_worker_environment_unprotected")
    files = f"repos/{CORE}/contents/"
    raw = gh(f"{files}{MANIFEST_PATH}?ref={core_sha}", raw=True)
    decision = manifest(raw, artifact_id, time_ms())
    source, core = decision["source"], decision["runtime"]
    for repo, repo_id, run, sha, path in (
        (API_REPOSITORY, API_ID, source["artifact_run_id"], source["sha"], ARTIFACT_WORKFLOW),
        (API_REPOSITORY, API_ID, source["final_run_id"], source["sha"], FINAL_WORKFLOW),
        (CORE, CORE_ID, core["core_final_run_id"], core["core_source_sha"], FINAL_WORKFLOW),
    ):
        check_run(decode(gh(f"repos/{repo}/actions/runs/{run}")), repo_id, run, sha, path)
    ha = runtime_readback(gh(f"{files}{RUNTIME_PATH}?ref={core_sha}", raw=True), decision, time_ms())
    selected = decision["apple_release"]
    release = APPLE_RELEASE_READERS[selected["target_device"]](int(selected["run_id"]))
    require(sha256(release) == selected["release_assignment_sha256"],"private_worker_apple_release_binding")
    tar = artifact(source,"artifact_id","host-wake-private-worker-","host-wake-private-worker.tar.gz")
    evidence = artifact(source,"evidence_artifact_id","host-wake-private-worker-evidence-","host-wake-private-worker-evidence.json")
    worker, config, product = package(tar, evidence, decision)
    custody_raw = gh(f"{files}{CUSTODY_PATH}?ref={core_sha}", raw=True)
    require(sha256(custody_raw) == decision["custody"]["document_sha256"], "private_worker_custody_digest")
    custody = decode(custody_raw)
    check_custody_metadata(custody, product, decode(release))
    cross = ("core_assignment_sha256","intent_ingress_binding_sha256","callback_ingress_binding_sha256",
             "role_scope_sha256","operator_grant_readback_sha256","core_verify_spki_sha256","api_verify_spki_sha256")
    provider = decision["provider"]
    require(all(custody[key] == ha[key] for key in cross)
            and custody["core_installed_release_binding_sha256"] == sha256(canonical(ha))
            and custody["provider_account_binding_sha256"] == sha256(canonical(provider["account_id"]))
            and custody["database_resource_binding_sha256"] == sha256(canonical([provider["database_id"],provider["database_name"]]))
            and custody["rollback_binding_sha256"] == sha256(canonical([
                provider["rollback_deployment_id"],provider["rollback_version_id"],provider["rollback_worker_sha256"]
            ])), "private_worker_custody_join")
    pinned_main(core_sha)
    fresh(decision,time_ms())
    out.mkdir(mode=0o700)
    for name,value in (("operator-worker.js",worker),("wrangler.closed.json",config),("approved-manifest.json",raw),
                       ("apple-release.json",release),("package-evidence.json",evidence)):
        (out/name).write_bytes(value)
    (out/"staged.json").write_bytes(canonical({"core_manifest_sha":core_sha,"manifest_sha256":sha256(raw),
        "bundle_sha256":sha256(worker),"config_sha256":sha256(config),"wrangler_version":product["wrangler_version"],
        "approval_transcript_sha256":decision["approval"]["transcript_sha256"]}))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("core_sha")
    cli.add_argument("artifact_id")
    cli.add_argument("output",type=Path)
    args = cli.parse_args()
    try:
        stage(args.core_sha,args.artifact_id,args.output)
    except (ReleaseRejected, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError,
            tarfile.TarError, zipfile.BadZipFile) as exc:
        raise SystemExit(str(exc) if isinstance(exc, ReleaseRejected) else "private_worker_staging_rejected") from None

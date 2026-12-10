"""Offline deny-only private first-deploy review. No transport or effects."""
from __future__ import annotations

import argparse
from io import BytesIO
from pathlib import Path
import sys
import tarfile

from consume_watch_machine_production import (
    COMMIT, DECIMAL, DIGEST, Denied, ENVIRONMENT, MAX_BUNDLE, MAX_EVIDENCE,
    canonical, check_integrated_artifact, decode, digest, fields, is_match, need,
)
from reserve_private_worker_names import WORKER_ID, NAMES, match

ROLE_CLASS = ("WatchMomentOwner", "WatchMachineBrokerReplayActor")
MEMBERS = ("watch-machine-authority.mjs", "watch-machine-broker.mjs")
EMPTY = {"deployed": False, "workers_dev": False, "previews": False,
         "routes": [], "domains": [], "references": [], "versions": []}
NO_EFFECTS = {"bind_database":False,"bind_actor":False,"bind_service":False,
              "modify_access":False,"change_serving_relay":False,"authorize_egress":False,
              "attach_trigger":False,"activate_push":False}


def target_plan(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 8192, "BOOTSTRAP_TARGETS_UNAVAILABLE")
    targets = decode(raw)
    fields(targets, "schema_version kind account_scope_sha256 no_routes_observation_sha256 workers",
           "BOOTSTRAP_TARGETS_UNBOUND")
    need(raw == canonical(targets) + b"\n" and type(targets["schema_version"]) is int
         and targets["schema_version"] == 1 and targets["kind"] == "watch_empty_metadata_readback_v1"
         and all(targets[k] is None or (is_match(DIGEST, targets[k]) and targets[k] != "0"*64)
                 for k in ("account_scope_sha256", "no_routes_observation_sha256")),
         "BOOTSTRAP_TARGETS_UNBOUND")
    workers = targets["workers"]
    need(type(workers) is list and len(workers) == len(NAMES), "BOOTSTRAP_TARGETS_UNBOUND")
    for row,name in zip(workers,NAMES):
        fields(row,"name worker_id closed","BOOTSTRAP_WORKER_UNBOUND")
        need(row["name"] == name and match(WORKER_ID,row["worker_id"])
             and canonical(row["closed"]) in (canonical(EMPTY),canonical(EMPTY | {"versions":None})), "BOOTSTRAP_WORKER_NOT_EMPTY")
    need(len({row["worker_id"] for row in workers}) == len(NAMES), "BOOTSTRAP_WORKER_ALIAS")
    return targets,workers


def source_plan(inventory_bytes, artifact_bytes, now):
    need(type(inventory_bytes) is bytes and 0 < len(inventory_bytes) <= MAX_EVIDENCE
         and type(artifact_bytes) is bytes and 0 < len(artifact_bytes) <= MAX_BUNDLE,
         "BOOTSTRAP_EXACT_ARTIFACT_UNAVAILABLE")
    inv = decode(inventory_bytes)
    fields(inv, "schema_version kind manifest_id core_manifest_sha manifest_sha256 relay environment "
           "consumer_workflow_sha inventory_run_id inventory_run_attempt rollback_digest custody_metadata_digest "
           "expires_at_ms provider_inventory_verified activation_allowed next_gate", "BOOTSTRAP_INVENTORY_UNBOUND")
    relay = inv["relay"]
    fields(relay, "source_sha artifact_id artifact_zip_sha256 artifact_runnable_sha256 final_run_id final_run_attempt "
           "builder_run_id builder_run_attempt builder_workflow_sha builder_workflow_blob","BOOTSTRAP_ARTIFACT_UNBOUND")
    need(inventory_bytes == canonical(inv) + b"\n" and type(inv["schema_version"]) is int
         and inv["schema_version"] == 1 and inv["kind"] == "watch_machine_exact_git_evidence_inventory_v1"
         and inv["environment"] == ENVIRONMENT and inv["activation_allowed"] is False
         and inv["provider_inventory_verified"] is False and
         inv["next_gate"] == "PROTECTED_PRODUCTION_CUSTODY_ADAPTER_UNAVAILABLE"
         and type(now) is type(inv["expires_at_ms"]) is int and 0 < now < inv["expires_at_ms"]
         and all(is_match(COMMIT,relay[k]) for k in ("source_sha","builder_workflow_sha","builder_workflow_blob"))
         and all(is_match(COMMIT,inv[k]) for k in ("core_manifest_sha","consumer_workflow_sha"))
         and all(is_match(DIGEST,inv[k]) for k in ("manifest_sha256","rollback_digest","custody_metadata_digest"))
         and all(is_match(DECIMAL,relay[k]) for k in ("artifact_id","final_run_id","final_run_attempt",
                                                    "builder_run_id","builder_run_attempt"))
         and relay["source_sha"] == relay["builder_workflow_sha"]
         and relay["final_run_id"] != relay["builder_run_id"]
         and is_match(DIGEST,relay["artifact_zip_sha256"])
         and relay["artifact_runnable_sha256"] == digest(artifact_bytes), "BOOTSTRAP_ARTIFACT_UNBOUND")
    check_integrated_artifact(artifact_bytes,relay)
    with tarfile.open(fileobj=BytesIO(artifact_bytes),mode="r|gz") as archive:
        module_hashes = {item.name:digest(archive.extractfile(item).read())
                         for item in archive if item.name in MEMBERS}
    return inv,relay,module_hashes


def make_review(target_bytes, *, inventory_bytes=None, artifact_bytes=None, now=None):
    target,workers = target_plan(target_bytes)
    ready = inventory_bytes is not None or artifact_bytes is not None
    if ready:
        need(target["account_scope_sha256"] is not None and target["no_routes_observation_sha256"] is not None
             and all(row["closed"]["versions"] == [] for row in workers), "BOOTSTRAP_PROVIDER_READBACK_INCOMPLETE")
        inv,relay,hashes = source_plan(inventory_bytes,artifact_bytes,now)
        source = {"relay":relay,"core_manifest_sha":inv["core_manifest_sha"],
                  "core_manifest_sha256":inv["manifest_sha256"],"rollback_sha256":inv["rollback_digest"],
                  "git_inventory_sha256":digest(inventory_bytes),"expires_at_ms":inv["expires_at_ms"]}
    else:
        source,hashes = None,{}
    stages=[]
    for row,klass,member in zip(workers,ROLE_CLASS,MEMBERS):
        stages.append({"name":row["name"],"worker_id":row["worker_id"],"module_member":member,
                       "module_sha256":hashes.get(member),"binding_names":[],
                       "new_sqlite_classes":[klass],"source_legacy_migration":False,
                       "workers_dev":False,"previews":False,"routes":[],"domains":[],
                       "fetch_policy":"deny_only","provider_egress":False})
    return {"schema_version":1,"kind":"watch_private_denied_first_deploy_review_v1",
            "source":source,"provider_readback_sha256":digest(target_bytes),
            "account_scope_sha256":target["account_scope_sha256"],
            "no_routes_observation_sha256":target["no_routes_observation_sha256"],
            "stages":stages,"edge_remains_reserved_only":{"name":workers[2]["name"],"worker_id":workers[2]["worker_id"]},
            "prohibited_effects":NO_EFFECTS,"owner_approval":None,
            "execution_authorized":False,"activation_allowed":False}


def main():
    p=argparse.ArgumentParser(description="Review-only: no provider or GitHub calls.")
    p.add_argument("--targets",type=Path,required=True)
    p.add_argument("--inventory",type=Path)
    p.add_argument("--artifact",type=Path)
    p.add_argument("--now-ms",type=int)
    a=p.parse_args()
    def read_bound(path,limit):
        if path is None:
            return None
        with path.open("rb") as f:
            return f.read(limit+1)
    try:
        row=make_review(read_bound(a.targets,8192),inventory_bytes=read_bound(a.inventory,MAX_EVIDENCE),
                        artifact_bytes=read_bound(a.artifact,MAX_BUNDLE),now=a.now_ms)
        sys.stdout.buffer.write(canonical(row | {"review_sha256":digest(canonical(row))})+b"\n")
    except (Denied,OSError,ValueError,TypeError):
        p.exit(2,"WATCH_BOOTSTRAP_REVIEW_REFUSED\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

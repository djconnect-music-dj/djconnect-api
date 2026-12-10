"""Read-only protected Workerd receipt producer and independent receipt reader."""
from argparse import ArgumentParser
from dataclasses import asdict
from pathlib import Path
import sys

from consume_watch_machine_production import (
    COMMIT, CORE, CORE_ID, DECIMAL, DIGEST, RELAY, RELAY_ID, Denied, authenticated_gh, canonical,
    check_repository, check_run, decode, digest, fields, is_match, need, parsed, read_artifact,
)
from qualify_denied_watch_artifact import qualify_selected
from select_official_denied_watch_bootstrap import from_bound_manifest, verify_hosted_readback

WORKFLOW = ".github/workflows/qualify-watch-denied-first-sqlite.yml"
CANDIDATE = "docs/release/watch-machine-production/DENIED_FIRST_SQLITE_QUALIFICATION.json"
MEMBER = "watch-denied-bootstrap-workerd-qualification.json"
KIND = "watch_denied_bootstrap_protected_qualification_v1"
MAX_RECEIPT_BYTES = 64_000


def qualified_input(gh, *, core_sha, core_digest, relay_sha):
    need(is_match(COMMIT,core_sha) and is_match(DIGEST,core_digest) and is_match(COMMIT,relay_sha),
         "QUALIFICATION_INPUT_LOCATOR_INVALID")
    check_repository(gh,CORE,CORE_ID)
    branch=parsed(gh,f"/repos/{CORE}/branches/main")
    need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha")==core_sha,
         "QUALIFICATION_CURRENT_PROTECTED_CORE_REQUIRED")
    raw=gh(f"/repos/{CORE}/contents/{CANDIDATE}?ref={core_sha}",raw=True)
    need(digest(raw)==core_digest,"QUALIFICATION_CANDIDATE_DIGEST_CHANGED")
    pins=decode_candidate(raw,relay_sha)
    capture=[]
    artifact_path=f"/repos/{RELAY}/actions/artifacts/{pins.artifact_id}/zip"
    def capture_artifact(path,**opts):
        answer=gh(path,**opts)
        if path==artifact_path:
            capture.append(answer)
        return answer
    verify_hosted_readback(capture_artifact,pins)
    need(len(capture)==1,"QUALIFICATION_PREPARATION_BYTES_NOT_RETAINED")
    return pins,capture[0]


def decode_candidate(raw,relay_sha):
    intent=decode(raw)
    fields(intent,"schema_version kind candidate_sha artifact_id artifact_sha256 source activation_allowed",
           "QUALIFICATION_CANDIDATE_FIELDS")
    need(type(intent["schema_version"]) is int and intent["schema_version"]==1 and
         intent["kind"]=="watch_denied_first_sqlite_qualification_only_v1" and
         intent["candidate_sha"]==relay_sha and intent["activation_allowed"] is False,
         "QUALIFICATION_CANDIDATE_SCOPE_INVALID")
    return from_bound_manifest(intent)


def github_qualification_run(gh, *, source, run_id, attempt, workflow_blob, completed):
    need(is_match(COMMIT,workflow_blob) and is_match(DECIMAL,run_id) and is_match(DECIMAL,attempt),
         "QUALIFICATION_PRODUCER_LOCATOR_INVALID")
    workflow=parsed(gh,f"/repos/{RELAY}/contents/{WORKFLOW}?ref={source}")
    need(workflow.get("path")==WORKFLOW and workflow.get("type")=="file" and workflow.get("sha")==workflow_blob,
         "QUALIFICATION_WORKFLOW_BLOB_CHANGED")
    if completed:
        check_run(gh,run_id,attempt,path=WORKFLOW,sha=source,event="workflow_dispatch")
        return
    run=parsed(gh,f"/repos/{RELAY}/actions/runs/{run_id}/attempts/{attempt}")
    need(run.get("id")==int(run_id) and run.get("run_attempt")==int(attempt)
         and run.get("path")==WORKFLOW and run.get("head_branch")=="main" and run.get("head_sha")==source
         and run.get("event")=="workflow_dispatch" and run.get("status")=="in_progress"
         and run.get("conclusion") is None and (run.get("head_repository") or {}).get("id")==RELAY_ID,
         "QUALIFICATION_CURRENT_EXACT_RUN_REQUIRED")


def assert_runtime_shape(runtime,pins):
    fields(runtime,"activation_allowed apple_or_apns_proof assembly_tar_sha256 assembly_zip_sha256 "
           "egress_trap_self_checks evidence_scope hosted_artifact_provenance_authenticated kind miniflare_version "
           "module_egress_attempts production_eligible provider_resources_created source_sha workloads",
           "QUALIFICATION_RUNTIME_FIELDS")
    need(runtime["source_sha"]==pins.sha and runtime["assembly_zip_sha256"]==pins.zip_sha256
         and runtime["assembly_tar_sha256"]==pins.tar_sha256 and type(runtime["module_egress_attempts"]) is int
         and runtime["module_egress_attempts"]==0 and type(runtime["egress_trap_self_checks"]) is int
         and runtime["egress_trap_self_checks"]==1 and
         runtime["kind"]=="watch_denied_bootstrap_workerd_qualification_v1"
         and runtime["evidence_scope"]=="LOCAL_CLOSED_RUNTIME_ONLY"
         and is_match(r"[0-9.]+(?:-[a-zA-Z0-9.-]+)?",runtime["miniflare_version"]) and
         all(runtime[k] is False for k in ("activation_allowed","apple_or_apns_proof",
             "hosted_artifact_provenance_authenticated","production_eligible","provider_resources_created")),
         "QUALIFICATION_RUNTIME_SOURCE_OR_EGRESS_MISMATCH")
    expect={role:{"configured_bindings":0,"default_404s":7,"module_sha256":sha,
                   "resolved_durable_object_class":True,"sqlite_class":klass}
            for role,sha,klass in pins.modules}
    need(canonical(runtime["workloads"])==canonical(expect),"QUALIFICATION_RUNTIME_MODULE_MISMATCH")


def receipt_bytes(*, pins, core_sha, core_digest, run_id, attempt, workflow_blob, runtime):
    assert_runtime_shape(runtime,pins)
    return canonical({"schema_version":1,"kind":KIND,"activation_allowed":False,"execution_authorized":False,
         "core_qualification_sha":core_sha,"core_qualification_sha256":core_digest,
         "producer_repository_id":RELAY_ID,"producer_workflow_blob":workflow_blob,"producer_run_id":run_id,
         "producer_attempt":attempt,"pins":asdict(pins),"workerd":runtime})+b"\n"


def review_verified_receipt(gh, *, expected, pins, core_owner_sha):
    """Independent no-egress ingredient, never a deployment approval or lease."""
    fields(expected,"core_qualification_sha core_qualification_sha256 producer_run_id producer_attempt "
           "producer_workflow_blob artifact_id artifact_zip_sha256 receipt_sha256","QUALIFICATION_RECEIPT_LOCATOR_FIELDS")
    need(is_match(COMMIT,core_owner_sha) and is_match(COMMIT,expected["core_qualification_sha"]) and
         all(is_match(DIGEST,expected[k]) for k in
             ("core_qualification_sha256","artifact_zip_sha256","receipt_sha256")),"QUALIFICATION_RECEIPT_LOCATOR_INVALID")
    # The approved execution manifest is written later. The same candidate
    # bytes must still be retained on current protected Core and at the
    # exact earlier protected qualification commit.
    check_repository(gh,CORE,CORE_ID)
    branch=parsed(gh,f"/repos/{CORE}/branches/main")
    need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha")==core_owner_sha,
         "QUALIFICATION_CURRENT_PROTECTED_CORE_REQUIRED")
    for sha in {expected["core_qualification_sha"],core_owner_sha}:
        raw=gh(f"/repos/{CORE}/contents/{CANDIDATE}?ref={sha}",raw=True)
        need(digest(raw)==expected["core_qualification_sha256"],"QUALIFICATION_CANDIDATE_DRIFT")
        need(decode_candidate(raw,pins.sha)==pins,"QUALIFICATION_CANDIDATE_SOURCE_DRIFT")
    run,attempt=expected["producer_run_id"],expected["producer_attempt"]
    workflow=expected["producer_workflow_blob"]
    github_qualification_run(gh,source=pins.sha,run_id=run,attempt=attempt,workflow_blob=workflow,completed=True)
    raw=read_artifact(gh,expected["artifact_id"],f"watch-denied-bootstrap-qualification-{run}-{attempt}",run,
                     pins.sha,expected["artifact_zip_sha256"],MEMBER,MAX_RECEIPT_BYTES)
    need(digest(raw)==expected["receipt_sha256"],"QUALIFICATION_RECEIPT_DIGEST_CHANGED")
    evidence=decode(raw)
    expected_bytes=receipt_bytes(pins=pins,core_sha=expected["core_qualification_sha"],
      core_digest=expected["core_qualification_sha256"],run_id=run,attempt=attempt,workflow_blob=workflow,
      runtime=evidence.get("workerd"))
    need(raw==expected_bytes,"QUALIFICATION_RECEIPT_BINDING_CHANGED")
    return digest(raw)


def prepare(gh, core_sha, core_digest, relay_sha, run_id, attempt, workflow_blob):
    pins,raw=qualified_input(gh,core_sha=core_sha,core_digest=core_digest,relay_sha=relay_sha)
    github_qualification_run(gh,source=relay_sha,run_id=run_id,attempt=attempt,workflow_blob=workflow_blob,completed=False)
    return pins,raw


def main():
    parser=ArgumentParser()
    parser.add_argument("--core-sha",required=True)
    parser.add_argument("--core-digest",required=True)
    parser.add_argument("--relay-sha",required=True)
    parser.add_argument("--run-id",required=True)
    parser.add_argument("--attempt",required=True)
    parser.add_argument("--workflow-blob",required=True)
    parser.add_argument("--toolchain-root",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    p=parser.parse_args()
    try:
        pins,raw=prepare(authenticated_gh,p.core_sha,p.core_digest,p.relay_sha,p.run_id,p.attempt,p.workflow_blob)
        report=decode(qualify_selected(raw,pins,toolchain_root=p.toolchain_root))
        result=receipt_bytes(pins=pins,core_sha=p.core_sha,core_digest=p.core_digest,run_id=p.run_id,
                             attempt=p.attempt,workflow_blob=p.workflow_blob,runtime=report)
        with p.output.open("xb") as file:
            file.write(result)
    except (Denied,TypeError,KeyError,ValueError,OSError):
        parser.exit(2,"WATCH_DENIED_BOOTSTRAP_PROTECTED_QUALIFICATION_REFUSED\n")
    return 0


if __name__=="__main__":
    raise SystemExit(main())

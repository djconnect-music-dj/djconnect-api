"""Publish only the fresh closed combined Relay archive, with external qualification.

Protected Core policy supplies the pin. Its distinct hosted workflow independently
compiles and proves the *same* runtime bytes. No local JSON is authoritative.
"""
from argparse import ArgumentParser
import os
from pathlib import Path
import stat
import subprocess
from time import time_ns

from consume_watch_machine_production import (
    BUILDER, CHANNELS, COMMIT, CORE, CORE_ID, DECIMAL, DIGEST, MAX_BUNDLE,
    MAX_EVIDENCE, RELAY_ID, Denied, authenticated_gh, bounded_integer, canonical,
    check_repository, decode, digest, exact_locator, fields, is_match, member,
    need, parsed,
)
from package_integrated_closed import COMPILED, COORDINATES, package_closed
from verify_integrated_builder_readback import git, verify_authoritative_inputs

SELECTOR_DIR = "docs/release/watch-machine-production"
SELECTOR = "INTEGRATED_RELAY_JOINT_QUALIFICATION.json"
JOINT_WORKFLOW = ".github/workflows/qualify-relay-integrated-closed.yml"
JOINT_MEMBER = "integrated-relay-joint-no-egress.json"
JOINT_JOB = "Qualify exact combined Relay offline"
JOINT_STEPS = ("Compile independent exact modules", "Qualify five channels and seven Watch operations without egress",
               "Upload immutable joint no-egress proof")
ACTIONS = ("native_challenge", "native_register", "native_status", "owner_snapshot",
           "pre_key_scope", "publication_challenge", "publication_dispatch")
NEGATIVES = ("foreign_ha", "foreign_owner", "public_fallback", "replayed",
             "revoked", "unproved_signed_role", "wrong_realm")


def _selector(gh):
    check_repository(gh, CORE, CORE_ID)
    branch = parsed(gh, f"/repos/{CORE}/branches/main")
    need(branch.get("protected") is True, "joint_selector_main_not_protected")
    source = exact_locator((branch.get("commit") or {}).get("sha"), COMMIT, "joint_selector_source")
    parent = f"/repos/{CORE}/contents/{SELECTOR_DIR}"
    rows = parsed(gh, parent + "?ref=" + source)
    need(type(rows) is list and all(type(r) is dict for r in rows), "joint_selector_directory_missing")
    matches = [r for r in rows if r.get("name") == SELECTOR]
    if not matches:
        return None
    need(len(matches) == 1 and matches[0].get("type") == "file", "joint_selector_invalid_entry")
    raw = gh(f"{parent}/{SELECTOR}?ref={source}", raw=True)
    value = decode(raw)
    fields(value, "schema_version kind relay_source_sha relay_source_tree final_run_id final_run_attempt "
           "toolchain_sha256 joint_run_sha joint_run_id joint_run_attempt joint_workflow_blob "
           "joint_artifact_id joint_artifact_zip_sha256 joint_proof_sha256 expires_at_ms", "joint_selector_fields")
    need(type(value["schema_version"]) is int and value["schema_version"] == 1
         and value["kind"] == "core_protected_relay_joint_no_egress_selector_v1",
         "joint_selector_kind")
    for key in ("relay_source_sha", "relay_source_tree", "joint_run_sha", "joint_workflow_blob"):
        exact_locator(value[key], COMMIT, "joint_selector_git_identity")
    for key in ("final_run_id", "final_run_attempt", "joint_run_id", "joint_run_attempt", "joint_artifact_id"):
        exact_locator(value[key], DECIMAL, "joint_selector_workflow_identity")
    for key in ("toolchain_sha256", "joint_artifact_zip_sha256", "joint_proof_sha256"):
        need(is_match(DIGEST, value[key]) and value[key] != "0"*64, "joint_selector_digest")
    current = parsed(gh, f"/repos/{CORE}/branches/main")
    need(current.get("protected") is True and (current.get("commit") or {}).get("sha") == source,
         "joint_selector_changed")
    return source, value


def _proof(gh, core_main, s):
    source, run_id, attempt, artifact_id = (s[k] for k in (
        "joint_run_sha", "joint_run_id", "joint_run_attempt", "joint_artifact_id"))
    root = f"/repos/{CORE}"
    relation = parsed(gh, f"{root}/compare/{source}...{core_main}")
    need((relation.get("base_commit") or {}).get("sha") == source
         and (relation.get("merge_base_commit") or {}).get("sha") == source
         and relation.get("status") in ("identical", "ahead"), "joint_proof_source_not_core_main_ancestor")
    workflow = parsed(gh, f"{root}/contents/{JOINT_WORKFLOW}?ref={source}")
    need(workflow.get("path") == JOINT_WORKFLOW and workflow.get("type") == "file"
         and workflow.get("sha") == s["joint_workflow_blob"], "joint_proof_workflow_blob")
    workflow_id = parsed(gh, f"{root}/actions/workflows/{JOINT_WORKFLOW.rsplit('/',1)[1]}").get("id")
    run_path = f"{root}/actions/runs/{run_id}/attempts/{attempt}"
    run = parsed(gh, run_path)
    need(type(workflow_id) is int and workflow_id > 0 and run.get("workflow_id") == workflow_id
         and (run.get("id"), run.get("run_attempt"), run.get("head_sha")) == (int(run_id),int(attempt),source)
         and (run.get("path"), run.get("head_branch"), run.get("event"), run.get("status"), run.get("conclusion"))
         == (JOINT_WORKFLOW, "main", "workflow_dispatch", "completed", "success")
         and (run.get("head_repository") or {}).get("id") == CORE_ID, "joint_proof_run")
    jobs = parsed(gh, run_path + "/jobs?per_page=30")
    rows = jobs.get("jobs")
    need(jobs.get("total_count") == 1 and type(rows) is list and len(rows) == 1 and type(rows[0]) is dict,
         "joint_proof_job")
    job, = rows
    need((job.get("name"), job.get("head_sha"), job.get("run_id"), job.get("run_attempt"),
          job.get("status"), job.get("conclusion")) ==
         (JOINT_JOB, source, int(run_id), int(attempt), "completed", "success"), "joint_proof_job")
    steps = job.get("steps")
    need(type(steps) is list and all(type(row) is dict for row in steps) and all(
        [(step.get("status"), step.get("conclusion")) for step in steps if step.get("name") == name]
        == [("completed", "success")] for name in JOINT_STEPS), "joint_proof_steps")
    path = f"{root}/actions/artifacts/{artifact_id}"
    row = parsed(gh, path)
    build = row.get("workflow_run") or {}
    need((row.get("id"), row.get("name")) == (int(artifact_id), f"core-relay-joint-no-egress-{run_id}-{attempt}")
         and row.get("expired") is False and row.get("digest") == "sha256:"+s["joint_artifact_zip_sha256"]
         and bounded_integer(row.get("size_in_bytes"), 1, MAX_EVIDENCE)
         and (build.get("id"), build.get("head_sha"), build.get("head_repository_id")) ==
         (int(run_id), source, CORE_ID), "joint_proof_artifact")
    zip_bytes = gh(path+"/zip", limit=MAX_EVIDENCE)
    need(digest(zip_bytes) == s["joint_artifact_zip_sha256"], "joint_proof_zip_digest")
    raw = member(zip_bytes, JOINT_MEMBER, MAX_EVIDENCE)
    need(digest(raw) == s["joint_proof_sha256"], "joint_proof_member_digest")
    return decode(raw)


def checked_record(gh, *, coordinates, source_tree, toolchain, modules, now):
    selected = _selector(gh)
    if selected is None:
        return None
    core_main, s = selected
    identity = {k:coordinates[k] for k in ("source_sha","final_run_id","final_run_attempt")}
    need((s["relay_source_sha"],s["relay_source_tree"],s["final_run_id"],s["final_run_attempt"],s["toolchain_sha256"]) ==
         (identity["source_sha"],source_tree,identity["final_run_id"],identity["final_run_attempt"],toolchain)
         and bounded_integer(s["expires_at_ms"], now()+1, now()+86400000), "joint_selector_stale_or_different")
    proof = _proof(gh, core_main, s)
    fields(proof, "schema_version kind relay_repository_id relay_source_sha relay_source_tree final_run_id "
           "final_run_attempt toolchain_sha256 module_sha256 channels watch_actions negatives installation_pair_sha256 "
           "outbound_provider_attempts activation_allowed", "joint_proof_fields")
    scopes = proof["installation_pair_sha256"]
    need(type(proof["schema_version"]) is int and proof["schema_version"] == 1
         and proof["kind"] == "core_independent_relay_joint_no_egress_v1"
         and proof["relay_repository_id"] == RELAY_ID
         and proof["relay_source_sha"] == identity["source_sha"] and proof["relay_source_tree"] == source_tree
         and proof["final_run_id"] == identity["final_run_id"] and proof["final_run_attempt"] == identity["final_run_attempt"]
         and proof["toolchain_sha256"] == toolchain and proof["module_sha256"] == modules
         and proof["channels"] == CHANNELS and proof["watch_actions"] == list(ACTIONS)
         and proof["negatives"] == list(NEGATIVES) and proof["activation_allowed"] is False
         and type(proof["outbound_provider_attempts"]) is int and proof["outbound_provider_attempts"] == 0
         and type(scopes) is list and len(scopes)==2 and all(is_match(DIGEST,x) and x!="0"*64 for x in scopes)
         and scopes[0]!=scopes[1] and _selector(gh) == selected and now() < s["expires_at_ms"],
         "joint_proof_not_exact_zero_egress")
    return dict(kind="verified_fresh_integrated_compile_v1", repository_id=RELAY_ID, workflow_path=BUILDER,
                source_tree=source_tree, toolchain_sha256=toolchain, joint_evidence_sha256=s["joint_proof_sha256"],
                provider_attempts=0, module_sha256=modules, **coordinates)


def publish(gh, *, coordinates, source_tree, workflow_blob, toolchain, compiled, now):
    def recheck():
        verify_authoritative_inputs(gh, source=coordinates["source_sha"],tree=source_tree,
                                    workflow_blob=workflow_blob, final_id=coordinates["final_run_id"],
                                    final_attempt=coordinates["final_run_attempt"], builder_id=coordinates["builder_run_id"],
                                    builder_attempt=coordinates["builder_run_attempt"])
    recheck()
    hashes = {k:digest(v) for k,v in compiled.items()}
    record = checked_record(gh, coordinates=coordinates, source_tree=source_tree, toolchain=toolchain,
                            modules=hashes, now=now)
    if record is None:
        return None

    def independently_verified(pinned, exact_hashes):
        need(pinned == coordinates and exact_hashes == hashes, "joint_proof_launcher_input_drift")
        recheck()
        again = checked_record(gh, coordinates=coordinates, source_tree=source_tree, toolchain=toolchain,
                               modules=exact_hashes, now=now)
        need(again == record, "joint_proof_changed")
        return again

    return package_closed(coordinates=coordinates, compiled=compiled, verify_build=independently_verified)


def _locked_modules(path):
    need(path.is_absolute() and path.resolve() == path and path.is_dir(), "joint_compiler_directory")
    result = {}
    for name in COMPILED:
        target = path/name
        info = target.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= MAX_BUNDLE,
             "joint_compiler_module")
        result[name] = target.read_bytes()
        need(len(result[name]) == info.st_size, "joint_compiler_module_changed")
    return result


def main():
    parser = ArgumentParser()
    for arg in COORDINATES:
        parser.add_argument("--"+arg.replace("_","-"), required=True)
    parser.add_argument("--compiled-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parsed_args = vars(parser.parse_args())
    source = parsed_args["source_sha"]
    compiled_dir = parsed_args.pop("compiled_dir")
    output_dir = parsed_args.pop("output_dir")
    try:
        need(git("rev-parse","HEAD") == source and not git("status","--porcelain","--untracked-files=normal"),
             "joint_compiler_dirty_source")
        lock = Path("package-lock.json").read_bytes()
        # The independent qualification must use these exact dependency bytes.
        toolchain = digest(lock)
        result = publish(authenticated_gh, coordinates=parsed_args, source_tree=git("rev-parse","HEAD^{tree}"),
                         workflow_blob=git("rev-parse", "HEAD:"+BUILDER), toolchain=toolchain,
                         compiled=_locked_modules(compiled_dir), now=lambda:time_ns()//1000000)
        if result is None:
            print("CLOSED_JOINT_QUALIFICATION_NOT_BOUND")
            return
        _name, member_name, contents = result
        need(output_dir.is_absolute() and output_dir.parent.resolve() == output_dir.parent,
             "joint_publisher_output_path")
        output_dir.mkdir(mode=0o700, exist_ok=False)
        with (output_dir/member_name).open("xb") as file:
            file.write(contents)
        print("CLOSED_JOINT_QUALIFICATION_BOUND")
    except (Denied, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error)+"\n" if isinstance(error, Denied) else "integrated_closed_publisher_failed\n")


if __name__ == "__main__":
    main()

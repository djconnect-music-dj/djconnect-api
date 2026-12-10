"""Immutable protected candidate preparation verification; no authorization/effect."""
from dataclasses import dataclass
from io import BytesIO
import tarfile

from consume_watch_machine_production import (
    COMMIT, DECIMAL, DIGEST, FINAL, RELAY, RELAY_ID, canonical,
    check_repository, check_run, decode, digest, fields, is_match, member, need, parsed,
)

ASSEMBLY_WORKFLOW = ".github/workflows/watch-machine-assembly-artifact.yml"
ZIP_MEMBER = "watch-machine-assembly.tar.gz"
MAX_INPUT = 512_000
MAX_EXPANDED = 5_000_000
ROLES = (("watch-machine-authority","WatchMomentOwner"),
         ("watch-machine-broker","WatchMachineBrokerReplayActor"))


@dataclass(frozen=True)
class Pins:
    sha: str
    tree: str
    final_workflow_blob: str
    preparation_workflow_blob: str
    final_run_id: str
    final_attempt: str
    preparation_run_id: str
    preparation_attempt: str
    artifact_id: str
    zip_sha256: str
    tar_sha256: str
    modules: tuple


def from_bound_manifest(intent):
    """Parse only the fixed shape. Trust comes from independent manifest readback."""
    src=intent["source"]
    fields(src,"tree final_workflow_blob preparation_workflow_blob final_run_id final_attempt "
           "preparation_run_id preparation_attempt artifact_zip_sha256 modules","BOOTSTRAP_SOURCE_SELECTOR_FIELDS")
    modules=src["modules"]
    fields(modules," ".join(r+".mjs" for r,_ in ROLES),"BOOTSTRAP_EXACT_TWO_MODULES_REQUIRED")
    sha=intent["candidate_sha"]
    need(all(is_match(COMMIT,x) for x in
             (sha,src["tree"],src["final_workflow_blob"],src["preparation_workflow_blob"]))
         and all(is_match(DECIMAL,x) for x in (intent["artifact_id"],src["final_run_id"],src["final_attempt"],
                  src["preparation_run_id"],src["preparation_attempt"]))
         and src["final_run_id"] != src["preparation_run_id"]
         and all(is_match(DIGEST,x) and x!="0"*64 for x in
                 (src["artifact_zip_sha256"],intent["artifact_sha256"],*modules.values())),
         "BOOTSTRAP_SOURCE_SELECTOR_INVALID")
    return Pins(sha,src["tree"],src["final_workflow_blob"],src["preparation_workflow_blob"],
                src["final_run_id"],src["final_attempt"],src["preparation_run_id"],src["preparation_attempt"],
                intent["artifact_id"],src["artifact_zip_sha256"],intent["artifact_sha256"],
                tuple((r,modules[r+".mjs"],klass) for r,klass in ROLES))


def validate_official_bytes(raw,pins):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT and digest(raw) == pins.zip_sha256,
         "BOOTSTRAP_PINNED_OFFICIAL_ZIP_REQUIRED")
    tar_bytes=member(raw,ZIP_MEMBER,MAX_INPUT)
    need(digest(tar_bytes)==pins.tar_sha256,"BOOTSTRAP_PINNED_OFFICIAL_TAR_REQUIRED")
    files={}
    total=0
    with tarfile.open(fileobj=BytesIO(tar_bytes),mode="r|gz") as archive:
        for index,row in enumerate(archive):
            if index==0 and row.name=="." and row.isdir():
                continue
            name=row.name.removeprefix("./")
            need(index<32 and row.isfile() and "/" not in name and name not in files and row.size>0,
                 "BOOTSTRAP_PREPARATION_MEMBER_INVALID")
            total+=row.size
            need(total<=MAX_EXPANDED,"BOOTSTRAP_PREPARATION_EXPANSION_LIMIT")
            with archive.extractfile(row) as source:
                files[name]=source.read()
    proof=decode(files["artifact-proof.json"])
    need(proof.get("kind")=="shared_watch_machine_preparation_artifact" and proof.get("source_sha")==pins.sha
         and proof.get("final_run_id")==pins.final_run_id and proof.get("activation_allowed") is False
         and proof.get("real_provider_egress") is False and proof.get("live_resources_changed") is False,
         "BOOTSTRAP_PREPARATION_PROOF_INVALID")
    for name,sha,_ in pins.modules:
        code=name+".mjs"
        need(digest(files[code])==sha==proof["outputs_sha256"][code],"BOOTSTRAP_MODULE_PIN_MISMATCH")
        config_file=name+".closed.jsonc"
        config=decode(files[config_file])
        expected={"name":"djc-"+name+"-candidate","main":"./"+code,
                  "compatibility_date":"2026-06-20","compatibility_flags":["nodejs_compat"],
                  "workers_dev":False,"preview_urls":False,"send_metrics":False,"routes":[]}
        need(canonical(config)==canonical(expected) and digest(files[config_file])==proof["outputs_sha256"][config_file],
             "BOOTSTRAP_CONFIG_NOT_CLOSED")
    return tar_bytes


def verify_hosted_readback(gh,pins,*,download=True):
    """Requires pinned protected manifest data from independent upstream readback."""
    check_repository(gh,RELAY,RELAY_ID)
    branch=parsed(gh,f"/repos/{RELAY}/branches/main")
    need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha")==pins.sha,
         "BOOTSTRAP_PINNED_MAIN_NO_LONGER_CURRENT")
    commit=parsed(gh,f"/repos/{RELAY}/git/commits/{pins.sha}")
    need(commit.get("sha")==pins.sha and (commit.get("tree") or {}).get("sha")==pins.tree,
         "BOOTSTRAP_PINNED_TREE_MISMATCH")
    for workflow,expected in ((FINAL,pins.final_workflow_blob),(ASSEMBLY_WORKFLOW,pins.preparation_workflow_blob)):
        row=parsed(gh,f"/repos/{RELAY}/contents/{workflow}?ref={pins.sha}")
        need(row.get("path")==workflow and row.get("type")=="file" and row.get("sha")==expected,
             "BOOTSTRAP_PINNED_WORKFLOW_BLOB_MISMATCH")
    check_run(gh,pins.final_run_id,pins.final_attempt,path=FINAL,sha=pins.sha,event="workflow_run")
    check_run(gh,pins.preparation_run_id,pins.preparation_attempt,path=ASSEMBLY_WORKFLOW,sha=pins.sha,event="workflow_run")
    path=f"/repos/{RELAY}/actions/artifacts/{pins.artifact_id}"
    row=parsed(gh,path)
    run=row.get("workflow_run") or {}
    need(row.get("id")==int(pins.artifact_id) and row.get("name")=="watch-machine-preparation-"+pins.sha
         and row.get("expired") is False and row.get("digest")=="sha256:"+pins.zip_sha256
         and run.get("id")==int(pins.preparation_run_id) and run.get("repository_id")==RELAY_ID
         and run.get("head_repository_id")==RELAY_ID and run.get("head_branch")=="main"
         and run.get("head_sha")==pins.sha,"BOOTSTRAP_OFFICIAL_READBACK_MISMATCH")
    if not download:
        return None
    raw=gh(path+"/zip",limit=MAX_INPUT)
    return validate_official_bytes(raw,pins)

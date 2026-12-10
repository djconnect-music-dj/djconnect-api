"""Review-only protected intent read; cannot furnish an executor Approval."""
from argparse import ArgumentParser
import time

from consume_watch_machine_production import (
    COMMIT, CORE, CORE_ID, DECIMAL, DIGEST, FINAL, RELAY, RELAY_ID, Denied,
    authenticated_gh, canonical, check_repository, check_run, decode, digest,
    fields, is_match, need, parsed,
)

from select_official_denied_watch_bootstrap import from_bound_manifest, verify_hosted_readback

PATH = "docs/release/watch-machine-production/DENIED_FIRST_SQLITE_BOOTSTRAP.json"
from select_official_denied_watch_bootstrap import ASSEMBLY_WORKFLOW as ASSEMBLY
KIND = "watch_denied_first_sqlite_bootstrap_owner_intent_v1"
SCOPE = "WATCH_DENIED_FIRST_PRIVATE_DEPLOY_V1"
ACTION = "deployment"
MODE = "execute"
TARGET = "cloudflare_watch_denied_first_sqlite"
PROFILE = "INTERNAL_RELEASE"
KEYS = ("action","execution_mode","candidate_sha","manifest_id","artifact_id","artifact_sha256",
        "target","platform_version","release_profile","core_manifest_sha","core_manifest_sha256")


def read_bound_intent(gh, proposed, now, *, download):
    fields(proposed," ".join(KEYS),"BOOTSTRAP_DISPATCH_FIELDS")
    need((proposed["action"],proposed["execution_mode"],proposed["target"],proposed["release_profile"])
         == (ACTION,MODE,TARGET,PROFILE) and
         all(is_match(COMMIT,proposed[k]) for k in ("candidate_sha","core_manifest_sha")) and
         all(is_match(DIGEST,proposed[k]) for k in ("artifact_sha256","core_manifest_sha256")) and
         is_match(DECIMAL,proposed["artifact_id"]) and
         is_match(r"release-[a-zA-Z0-9._-]{1,140}",proposed["manifest_id"]) and
         is_match(r"[0-9]+\.[0-9]+",proposed["platform_version"]),"BOOTSTRAP_DISPATCH_INVALID")
    for repo,rid,sha in ((CORE,CORE_ID,proposed["core_manifest_sha"]),):
        check_repository(gh,repo,rid)
        branch=parsed(gh,f"/repos/{repo}/branches/main")
        need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha")==sha,
             "BOOTSTRAP_CURRENT_PROTECTED_SOURCE_REQUIRED")
    raw=gh(f"/repos/{CORE}/contents/{PATH}?ref={proposed['core_manifest_sha']}",raw=True)
    need(digest(raw)==proposed["core_manifest_sha256"],"BOOTSTRAP_OWNER_INTENT_DIGEST_MISMATCH")
    intent=decode(raw)
    fields(intent,"schema_version kind scope action execution_mode candidate_sha manifest_id artifact_id "
           "artifact_sha256 target platform_version release_profile source authorization "
           "executor_intent_sha256 provider_capture_sha256 no_egress_proof_sha256 activation_allowed",
           "BOOTSTRAP_OWNER_INTENT_FIELDS")
    need(type(intent["schema_version"]) is int and intent["schema_version"]==1 and intent["kind"]==KIND
         and intent["scope"]==SCOPE and intent["activation_allowed"] is False
         and all(intent[k]==proposed[k] for k in KEYS[:-2])
         and all(is_match(DIGEST,intent[k]) for k in ("executor_intent_sha256","provider_capture_sha256",
                                                     "no_egress_proof_sha256")),
         "BOOTSTRAP_OWNER_INTENT_NOT_BOUND")
    authority=intent["authorization"]
    fields(authority,"state owner_receipt_sha256 expires_at_ms","BOOTSTRAP_OWNER_APPROVAL_FIELDS")
    need(authority["state"]=="APPROVED" and is_match(DIGEST,authority["owner_receipt_sha256"])
         and type(now) is type(authority["expires_at_ms"]) is int and 0 < now < authority["expires_at_ms"],
         "BOOTSTRAP_OWNER_INTENT_NOT_CURRENT")
    pins=from_bound_manifest(intent)
    archive=verify_hosted_readback(gh,pins,download=download)
    # This proves its immutable selection, not independently approved effects.
    return intent,pins,archive


def verify_intent(gh, proposed, now):
    read_bound_intent(gh,proposed,now,download=False)
    return {"status":"BOOTSTRAP_INTENT_LOCATOR_VERIFIED_READ_ONLY","activation_allowed":False,
            "execution_authorized":False,"owner_manifest_sha256":proposed["core_manifest_sha256"]}


QUALIFICATION_SELECTION = "docs/release/watch-machine-production/DENIED_FIRST_SQLITE_QUALIFICATION_SELECTION.json"


def verify_protected_entry(gh, proposed, now):
    """Read-only preflight; approval/custody executor remains unmounted."""
    from publish_denied_bootstrap_qualification import review_verified_receipt

    owner,pins,_=read_bound_intent(gh,proposed,now,download=False)
    selector_path=f"/repos/{CORE}/contents/{QUALIFICATION_SELECTION}?ref={proposed['core_manifest_sha']}"
    choice=decode(gh(selector_path,raw=True))
    fields(choice,"schema_version kind owner_manifest_sha256 qualification","QUALIFICATION_SELECTION_FIELDS")
    need(type(choice["schema_version"]) is int and choice["schema_version"]==1 and
         choice["kind"]=="watch_denied_first_sqlite_qualification_selection_v1" and
         choice["owner_manifest_sha256"]==proposed["core_manifest_sha256"],"QUALIFICATION_SELECTION_OWNER_MISMATCH")
    actual=review_verified_receipt(gh,expected=choice["qualification"],pins=pins,
                                   core_owner_sha=proposed["core_manifest_sha"])
    need(actual==owner["no_egress_proof_sha256"],"QUALIFICATION_RECEIPT_NOT_IN_OWNER_INTENT")
    return {"status":"BOOTSTRAP_INTENT_AND_NO_EGRESS_RECEIPT_VERIFIED_READ_ONLY","activation_allowed":False,
            "execution_authorized":False,"owner_manifest_sha256":proposed["core_manifest_sha256"],
            "qualification_receipt_sha256":actual}


def main():
    parser=ArgumentParser()
    for key in KEYS:
        parser.add_argument(key)
    try:
        row=verify_protected_entry(authenticated_gh,vars(parser.parse_args()),int(time.time()*1000))
        print(canonical(row).decode("ascii"))
    except (Denied,TypeError,KeyError,ValueError):
        parser.exit(2,"BOOTSTRAP_PROTECTED_INTENT_READ_REFUSED\n")
    return 0


if __name__=="__main__":
    raise SystemExit(main())

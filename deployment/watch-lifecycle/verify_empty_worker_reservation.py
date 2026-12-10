"""GitHub protected reservation review and exact Cloudflare reads; hosted execution has no write custody."""
from __future__ import annotations

import argparse
from http.client import HTTPSConnection, HTTPException
import os
from pathlib import Path
import sys
import time

from consume_watch_machine_production import (
    CORE, CORE_ID, RELAY, RELAY_ID, COMMIT, DIGEST, DECIMAL, ENVIRONMENT, MAX_EVIDENCE,
    Denied, authenticated_gh, bounded_integer, canonical, check_repository, check_run,
    decode, digest, exact_locator, fields, is_match, need, parsed, read_artifact,
)
from reserve_private_worker_names import NAMES, REF_FIELDS, plan_digest

WORKFLOW = ".github/workflows/watch-machine-empty-worker-reservation.yml"
INTENT = "docs/release/watch-machine-production/EMPTY_WORKER_RESERVATION.json"
RECEIPT = "empty-worker-reservation-dry-run.json"
HOST = "api.cloudflare.com"
CF_ID = r"[a-f0-9]{32}"
WORKER_NAME = r"[a-z0-9][a-z0-9-]{0,62}"
API_TOKEN = r"[A-Za-z0-9._~-]{16,256}"
MAX_PROVIDER = 64 * 1024
MAX_PIN = 4096
MAX_INTENT_MS = 24 * 60 * 60 * 1000


def read_intent(gh, *, core_sha, expected_digest, workflow_sha, now):
    exact_locator(core_sha,COMMIT,"RESERVATION_CORE_INTENT_SHA_INVALID")
    exact_locator(expected_digest,DIGEST,"RESERVATION_CORE_INTENT_DIGEST_INVALID")
    exact_locator(workflow_sha,COMMIT,"RESERVATION_WORKFLOW_SHA_INVALID")
    check_repository(gh,CORE,CORE_ID)
    check_repository(gh,RELAY,RELAY_ID)
    for repo,sha in ((CORE,core_sha),(RELAY,workflow_sha)):
        branch=parsed(gh,f"/repos/{repo}/branches/main")
        need(branch.get("protected") is True and (branch.get("commit") or {}).get("sha") == sha,
             "RESERVATION_PROTECTED_SOURCE_NOT_CURRENT")
    raw=gh(f"/repos/{CORE}/contents/{INTENT}?ref={core_sha}",raw=True)
    need(digest(raw) == expected_digest,"RESERVATION_CORE_INTENT_DIGEST_CHANGED")
    intent=decode(raw)
    fields(intent,"schema_version kind environment workflow_sha plan_sha256 account_sha256 read_pins_sha256 approval",
           "RESERVATION_CORE_INTENT_FIELDS")
    approval=intent["approval"]
    fields(approval,"state scope expires_at_ms transcript_sha256","RESERVATION_EXACT_OWNER_APPROVAL_MISSING")
    signed={key:value for key,value in intent.items() if key != "approval"} | {
        "approval_scope":approval["scope"],"approval_expires_at_ms":approval["expires_at_ms"]}
    need(type(intent["schema_version"]) is int and intent["schema_version"] == 1
         and intent["kind"] == "watch_empty_worker_metadata_reservation_v1" and intent["environment"] == ENVIRONMENT
         and intent["workflow_sha"] == workflow_sha and intent["plan_sha256"] == plan_digest()
         and all(is_match(DIGEST,intent[k]) and intent[k] != "0"*64 for k in ("account_sha256","read_pins_sha256"))
         and approval["state"] == "APPROVED" and approval["scope"] == "EXACT_EMPTY_WORKER_METADATA_REVIEW"
         and bounded_integer(approval["expires_at_ms"],now+1,now+MAX_INTENT_MS)
         and approval["transcript_sha256"] == digest(canonical(signed)), "RESERVATION_EXACT_OWNER_APPROVAL_MISSING")
    return intent


def read_pins(raw, intent):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_PIN and digest(raw) == intent["read_pins_sha256"],
         "RESERVATION_READ_PINS_UNAVAILABLE")
    p=decode(raw)
    fields(p,"schema_version kind account_id anchor_worker_id anchor_worker_name","RESERVATION_READ_PINS_FIELDS")
    need(type(p["schema_version"]) is int and p["schema_version"] == 1 and p["kind"] == "watch_empty_worker_read_pins_v1"
         and all(is_match(CF_ID,p[k]) and p[k] != "0"*32 for k in ("account_id","anchor_worker_id"))
         and is_match(WORKER_NAME,p["anchor_worker_name"]) and p["anchor_worker_name"] not in NAMES
         and not {"dev","preview","legacy"}.intersection(p["anchor_worker_name"].split("-"))
         and digest(canonical(["DJC-WATCH-RESERVATION-ACCOUNT-V1",p["account_id"]])) == intent["account_sha256"],
         "RESERVATION_READ_PINS_UNBOUND")
    return p


class ExactCloudflareReview:
    """Only GET immutable anchor followed by GET each fixed name. No provider action."""
    def __init__(self,pins,token,connection=HTTPSConnection):
        need(is_match(API_TOKEN,token),"RESERVATION_METADATA_READ_CREDENTIAL_UNAVAILABLE")
        self.__token=token
        self.__connection=connection
        self.__root="/client/v4/accounts/"+pins["account_id"]+"/workers/workers/"
        self.__anchor=pins["anchor_worker_id"]
        self.__anchor_name=pins["anchor_worker_name"]

    def get(self, identity):
        need(identity == self.__anchor or identity in NAMES,"RESERVATION_PROVIDER_READ_OUTSIDE_SCOPE")
        conn=self.__connection(HOST,timeout=10)
        try:
            conn.request("GET",self.__root+identity,headers={"Authorization":"Bearer "+self.__token,
                "Accept":"application/json","Accept-Encoding":"identity","Cache-Control":"no-store"})
            result=conn.getresponse()
            # A provider 404 is *not* automatically trusted absence. HTTP
            # errors, auth failures and redirects are never read/retried.
            if result.status == 404:
                return None
            need(result.status == 200 and result.getheader("Content-Encoding","identity") == "identity"
                 and result.getheader("Content-Type","").split(";")[0] == "application/json",
                 "RESERVATION_METADATA_READ_UNAVAILABLE")
            raw=result.read(MAX_PROVIDER+1)
            need(0 < len(raw) <= MAX_PROVIDER,"RESERVATION_METADATA_READ_UNAVAILABLE")
            data=decode(raw)
            need(type(data) is dict and data.get("success") is True and not data.get("errors")
                 and type(data.get("result")) is dict,"RESERVATION_METADATA_READ_UNAVAILABLE")
            return data["result"]
        except (OSError,ValueError,HTTPException):
            raise Denied("RESERVATION_METADATA_READ_UNAVAILABLE") from None
        finally:
            conn.close()

    def inspect(self):
        anchor=self.get(self.__anchor)
        need(type(anchor) is dict and anchor.get("id") == self.__anchor and anchor.get("name") == self.__anchor_name,
             "RESERVATION_EXACT_ACCOUNT_ANCHOR_UNAVAILABLE")
        out=[]
        for name in NAMES:
            row=self.get(name)
            if row is None:
                out.append({"name":name,"state":"not_found_requires_independent_absence"})
                continue
            need(row.get("name") == name and is_match(CF_ID,row.get("id")),"RESERVATION_PROVIDER_IDENTITY_UNBOUND")
            sd,refs=row.get("subdomain"),row.get("references")
            shell=("deployed_on" in row and row["deployed_on"] is None and type(sd) is dict
                   and sd.get("enabled") is False and sd.get("previews_enabled") is False
                   and type(refs) is dict and set(refs) == set(REF_FIELDS)
                   and all(type(refs[k]) is list and not refs[k] for k in REF_FIELDS))
            state="empty_metadata_requires_independent_closure_and_prior_receipt" if shell else "existing_not_verified_empty"
            out.append({"name":name,"state":state})
        return out


def dry_review(gh, *, core_sha, intent_digest, workflow_sha, own_run, own_attempt,
               read_pins_raw, read_token, now_fn, connection=HTTPSConnection):
    exact_locator(own_run,DECIMAL,"RESERVATION_RUN_INVALID")
    exact_locator(own_attempt,DECIMAL,"RESERVATION_RUN_ATTEMPT_INVALID")
    coordinates=dict(core_sha=core_sha,expected_digest=intent_digest,workflow_sha=workflow_sha)
    started=now_fn()
    intent=read_intent(gh,**coordinates,now=started)
    reviewed=ExactCloudflareReview(read_pins(read_pins_raw,intent),read_token,connection=connection).inspect()
    now=now_fn()
    need(now >= started and read_intent(gh,**coordinates,now=now) == intent,"RESERVATION_PROTECTED_INTENT_CHANGED")
    return {"schema_version":1,"kind":"watch_empty_worker_metadata_dry_run_v1","environment":ENVIRONMENT,
        "workflow_sha":workflow_sha,"run_id":own_run,"run_attempt":own_attempt,"core_manifest_sha":core_sha,
        "core_intent_sha256":intent_digest,"plan_sha256":plan_digest(),"account_scope_sha256":intent["account_sha256"],
        "expires_at_ms":intent["approval"]["expires_at_ms"],"metadata_observations":reviewed,
        "closure_attested":False,"write_adapter_available":False,"execution_authorized":False,"activation_allowed":False}


def read_verified_create_review(gh, *, core_sha, intent_digest, workflow_sha, prior_run, prior_attempt,
                         receipt_id, receipt_digest, now):
    exact_locator(receipt_digest,DIGEST,"RESERVATION_DRY_RUN_ARTIFACT_DIGEST_INVALID")
    intent=read_intent(gh,core_sha=core_sha,expected_digest=intent_digest,workflow_sha=workflow_sha,now=now)
    run=check_run(gh,prior_run,prior_attempt,path=WORKFLOW,sha=workflow_sha,event="workflow_dispatch")
    workflow=parsed(gh,f"/repos/{RELAY}/actions/workflows/watch-machine-empty-worker-reservation.yml")
    need(type(workflow.get("id")) is int and run.get("workflow_id") == workflow["id"],
         "RESERVATION_DRY_RUN_WORKFLOW_UNBOUND")
    data=read_artifact(gh,receipt_id,f"watch-empty-worker-dry-run-{prior_run}-{prior_attempt}",
                       prior_run,workflow_sha,receipt_digest,RECEIPT,MAX_EVIDENCE)
    r=decode(data)
    expected={"schema_version":1,"kind":"watch_empty_worker_metadata_dry_run_v1","environment":ENVIRONMENT,
        "workflow_sha":workflow_sha,"run_id":prior_run,"run_attempt":prior_attempt,"core_manifest_sha":core_sha,
        "core_intent_sha256":intent_digest,"plan_sha256":plan_digest(),"account_scope_sha256":intent["account_sha256"],
        "expires_at_ms":intent["approval"]["expires_at_ms"],"closure_attested":False,
        "write_adapter_available":False,"execution_authorized":False,"activation_allowed":False}
    need(type(r) is dict and set(r) == set(expected)|{"metadata_observations"}
         and data == canonical(r)+b"\n" and canonical({k:r[k] for k in expected}) == canonical(expected),
         "RESERVATION_DRY_RUN_RECEIPT_UNBOUND")
    observations=r["metadata_observations"]
    states={"not_found_requires_independent_absence","empty_metadata_requires_independent_closure_and_prior_receipt",
            "existing_not_verified_empty"}
    need(type(observations) is list and len(observations)==len(NAMES)
         and all(type(row) is dict and set(row)=={"name","state"} and row["name"]==name
                 and type(row["state"]) is str and row["state"] in states for name,row in zip(NAMES,observations)),
         "RESERVATION_DRY_RUN_RECEIPT_UNBOUND")
    return intent, r


def verify_create_review(gh, **coordinates):
    read_verified_create_review(gh, **coordinates)
    # The hosted CLI has no protected effect dependencies.
    # An authentic read-only receipt is not an authoritative absence/closure
    # attestation or the independent short-lived protected writer.
    raise Denied("RESERVATION_PROTECTED_WRITE_ADAPTER_UNAVAILABLE")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--phase",choices=("dry-run","create"),required=True)
    parser.add_argument("--core-sha",required=True)
    parser.add_argument("--intent-digest",required=True)
    parser.add_argument("--prior-run",default="")
    parser.add_argument("--prior-attempt",default="")
    parser.add_argument("--receipt-id",default="")
    parser.add_argument("--receipt-digest",default="")
    parser.add_argument("--out",type=Path)
    p=parser.parse_args()
    env=os.environ
    try:
        need(env.get("GITHUB_REPOSITORY") == RELAY and env.get("GITHUB_REPOSITORY_ID") == str(RELAY_ID)
             and env.get("GITHUB_REF") == "refs/heads/main" and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
             and env.get("GITHUB_WORKFLOW_REF") == f"{RELAY}/{WORKFLOW}@refs/heads/main",
             "RESERVATION_PROTECTED_DISPATCH_REQUIRED")
        coords=dict(core_sha=p.core_sha,intent_digest=p.intent_digest,workflow_sha=env.get("GITHUB_WORKFLOW_SHA"))
        chosen=dict(prior_run=p.prior_run,prior_attempt=p.prior_attempt,receipt_id=p.receipt_id,receipt_digest=p.receipt_digest)
        now=lambda:time.time_ns()//1_000_000
        if p.phase == "dry-run":
            need(not any(chosen.values()) and p.out is not None,"RESERVATION_PHASE_INPUTS_UNBOUND")
            result=dry_review(authenticated_gh,**coords,own_run=env.get("GITHUB_RUN_ID"),
                     own_attempt=env.get("GITHUB_RUN_ATTEMPT"),
                     read_pins_raw=env.get("WATCH_EMPTY_WORKER_READ_PINS","").encode("utf-8"),
                     read_token=env.get("WATCH_EMPTY_WORKER_METADATA_READ_TOKEN",""),now_fn=now)
            with p.out.open("xb") as f:
                f.write(canonical(result)+b"\n")
        else:
            need(all(chosen.values()) and p.out is None,"RESERVATION_PHASE_INPUTS_UNBOUND")
            verify_create_review(authenticated_gh,**coords,**chosen,now=now())
    except Denied as exc:
        print(str(exc),file=sys.stderr)
        return 2
    except (OSError,TypeError,KeyError,AttributeError,ValueError):
        print("RESERVATION_PROTECTED_INPUTS_UNAVAILABLE",file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

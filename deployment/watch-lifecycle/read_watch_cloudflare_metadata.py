"""Fixed-read Cloudflare metadata inventory; no provisioning or provider effect port."""
from hashlib import sha256
from http.client import HTTPSConnection, HTTPException
import argparse
import os
from pathlib import Path
import sys
import time

from consume_watch_machine_production import (
    DIGEST, ENVIRONMENT, RELAY, RELAY_ID, Denied, authenticated_gh,
    canonical, decode, digest, fields, is_match, manifest, need,
)

HOST = "api.cloudflare.com"
PREFIX = "/client/v4"
ACCOUNT = r"[0-9a-f]{32}"
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
SCRIPT = r"[a-z0-9][a-z0-9-]{0,62}"
ACCESS_DOMAIN = r"[a-z0-9][a-z0-9.-]{1,140}\.djconnect\.dev/v1/watch/moments/machine"
MAX_PLAN = 16_384
MAX_RESPONSE = 262_144
TAGS = frozenset({"broker", "edge", "authority"})


def load_plan(raw, expected):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_PLAN and is_match(DIGEST, expected)
         and digest(raw) == expected, "CF_INVENTORY_PLAN_DIGEST_MISMATCH")
    plan = decode(raw)
    fields(plan, "schema_version kind account_id application policy_id service_token_id database workers owner_namespace broker_replay_namespace",
           "CF_INVENTORY_PLAN_FIELDS")
    need(type(plan["schema_version"]) is int and plan["schema_version"] == 1
         and plan["kind"] == "watch_machine_cloudflare_inventory_pins_v1"
         and is_match(ACCOUNT,plan["account_id"])
         and all(is_match(UUID,plan[k]) for k in ("policy_id","service_token_id"))
         and all(is_match(ACCOUNT,plan[k]) for k in ("owner_namespace","broker_replay_namespace"))
         and plan["owner_namespace"] != plan["broker_replay_namespace"], "CF_INVENTORY_PLAN_SCOPE")
    app, db, workers = (plan[k] for k in ("application","database","workers"))
    fields(app,"id domain audience","CF_INVENTORY_ACCESS_FIELDS")
    fields(db,"id name","CF_INVENTORY_DATABASE_FIELDS")
    need(is_match(UUID,app["id"]) and is_match(ACCESS_DOMAIN,app["domain"])
         and is_match(DIGEST,app["audience"]) and app["domain"].split("/")[0] not in
         {"api.djconnect.dev","ha-dev.djconnect.dev","watch-ha-dev.djconnect.dev"}
         and is_match(UUID,db["id"]) and db["name"] == "djconnect_api"
         and type(workers) is dict and set(workers) == TAGS, "CF_INVENTORY_APPROVED_RESOURCES")
    for item in workers.values():
        fields(item,"name version_id","CF_INVENTORY_WORKER_FIELDS")
        need(is_match(SCRIPT,item["name"]) and not {"dev","preview","legacy"}.intersection(item["name"].split("-"))
             and is_match(UUID,item["version_id"]), "CF_INVENTORY_WORKER_SCOPE")
    need(len({x["name"] for x in workers.values()}) == len(TAGS)
         and len({x["version_id"] for x in workers.values()}) == len(TAGS),
         "CF_INVENTORY_WORKER_ALIAS")
    return plan


def exact_paths(plan):
    root = "/accounts/" + plan["account_id"]
    app = root + "/access/apps/" + plan["application"]["id"]
    return {"access_application":app, "access_policy":app+"/policies/"+plan["policy_id"],
            "database":root+"/d1/database/"+plan["database"]["id"]} | {
        tag: root+"/workers/scripts/"+item["name"]+"/versions/"+item["version_id"]
        for tag,item in plan["workers"].items()
    }


class FixedRead:
    """Bearer injected only by an already protected inventory step; no redirects or discovery."""
    def __init__(self, token, allowed_paths, *, connection=HTTPSConnection):
        need(is_match(r"[A-Za-z0-9._~-]{16,256}",token), "CF_INVENTORY_READ_CREDENTIAL_UNAVAILABLE")
        self._token = token
        self._allowed = frozenset(allowed_paths)
        self._connection = connection

    def get(self, path, unavailable):
        need(path in self._allowed, "CF_INVENTORY_PATH_NOT_ALLOWED")
        conn = self._connection(HOST, timeout=12)
        try:
            conn.request("GET", PREFIX+path, headers={"Authorization":"Bearer "+self._token,
                         "Accept":"application/json","Accept-Encoding":"identity","Cache-Control":"no-store"})
            response = conn.getresponse()
            # Do not parse provider error/detail, read any Location, or follow redirects.
            need(response.status == 200 and response.getheader("Content-Encoding","identity") == "identity"
                 and response.getheader("Content-Type","").split(";")[0] == "application/json", unavailable)
            body = response.read(MAX_RESPONSE+1)
            need(0 < len(body) <= MAX_RESPONSE, unavailable)
            payload = decode(body)
            need(type(payload) is dict and payload.get("success") is True
                 and not payload.get("errors") and type(payload.get("result")) is dict, unavailable)
            return payload["result"]
        except (OSError, ValueError, HTTPException):
            raise Denied(unavailable) from None
        finally:
            conn.close()


def exact_access(app, policy, plan):
    pinned = plan["application"]
    destinations = app.get("destinations",[])
    legacy = app.get("self_hosted_domains",[])
    need(app.get("id") == pinned["id"] and app.get("type") == "self_hosted"
         and app.get("aud") == pinned["audience"] and app.get("domain") == pinned["domain"]
         and type(destinations) is list and type(legacy) is list
         and legacy in ([],[pinned["domain"]])
         and app.get("options_preflight_bypass",False) is False, "CF_INVENTORY_ACCESS_APPLICATION_SCOPE")
    if destinations:
        # Never generalize the exact destination if a newer shape is returned.
        need(destinations in ([{"type":"public","uri":pinned["domain"]}],
                              [{"type":"public","uri":pinned["domain"],"overrides":[]}]),
             "CF_INVENTORY_ACCESS_APPLICATION_SCOPE")
    app_policies = app.get("policies")
    need(type(app_policies) is list and len(app_policies) == 1 and type(app_policies[0]) is dict
         and app_policies[0].get("id") == plan["policy_id"], "CF_INVENTORY_EXACT_POLICY_MEMBERSHIP")
    need(policy.get("id") == plan["policy_id"] and policy.get("decision") == "non_identity"
         and policy.get("include") == [{"service_token":{"token_id":plan["service_token_id"]}}]
         and policy.get("require") == [] and policy.get("exclude") == []
         and policy.get("policy_resolution_account_id") in (None,plan["account_id"]),
         "CF_INVENTORY_EXACT_MACHINE_POLICY")


def binding(version, tag, name, expected):
    # The version API exposes only metadata; extract the single approved binding.
    # Do not serialize it or any other binding, including plain-text variables.
    root = version.get("resources")
    rows = root.get("bindings") if type(root) is dict else None
    need(type(rows) is list and len(rows) <= 128 and all(type(x) is dict for x in rows), "CF_INVENTORY_WORKER_BINDINGS")
    hits = [x for x in rows if x.get("name") == name]
    need(len(hits) == 1 and all(hits[0].get(k) == v for k,v in expected.items()),
         "CF_INVENTORY_"+tag.upper()+"_EXACT_BINDING")
    return hits[0]


def check_resources(plan, reader):
    paths = exact_paths(plan)
    get = lambda key:reader.get(paths[key],"CF_INVENTORY_"+key.upper()+"_UNAVAILABLE")
    app, policy = get("access_application"),get("access_policy")
    exact_access(app,policy,plan)
    db = get("database")
    need(db.get("uuid") == plan["database"]["id"] and db.get("name") == plan["database"]["name"],
         "CF_INVENTORY_DATABASE_SCOPE")
    versions = {tag:get(tag) for tag in sorted(TAGS)}
    for tag,entry in versions.items():
        need(entry.get("id") == plan["workers"][tag]["version_id"],"CF_INVENTORY_WORKER_EXACT_VERSION")
    rpc = binding(versions["edge"],"edge","WATCH_MACHINE_AUTHORITY",{"type":"service",
            "service":plan["workers"]["authority"]["name"],"entrypoint":"WatchMomentRpc"})
    db_binding = binding(versions["authority"],"authority","DB",{"type":"d1","database_id":plan["database"]["id"]})
    need(rpc.get("environment") in (None,"production") and db_binding.get("id") in (None,plan["database"]["id"]),
         "CF_INVENTORY_WORKER_CROSS_SCOPE_BINDING")
    for tag,name,klass,namespace in (
        ("authority","WATCH_MOMENTS_OWNER","WatchMomentOwner","owner_namespace"),
        ("broker","WATCH_MACHINE_BROKER_REPLAY","WatchMachineBrokerReplayActor","broker_replay_namespace"),
    ):
        row = binding(versions[tag],tag,name,{"type":"durable_object_namespace","class_name":klass,
                                             "namespace_id":plan[namespace]})
        need(row.get("script_name") in (None,plan["workers"][tag]["name"])
             and row.get("environment") is None and row.get("dispatch_namespace") is None,
             "CF_INVENTORY_WORKER_CROSS_SCOPE_BINDING")


def inventory(raw_plan, *, expected, accepted_inventory_sha256, token, connection=HTTPSConnection):
    need(is_match(DIGEST,accepted_inventory_sha256),"CF_INVENTORY_PARENT_RECEIPT_MISSING")
    plan = load_plan(raw_plan,expected)
    reader = FixedRead(token,exact_paths(plan).values(),connection=connection)
    check_resources(plan,reader)
    # No raw provider values, token identifiers, URLs, descriptor bytes,
    # account IDs or mutable booleans from responses are emitted.
    return {"schema_version":1,"kind":"watch_machine_exact_cloudflare_metadata_v1","environment":ENVIRONMENT,
            "inventory_sha256":accepted_inventory_sha256,"metadata_plan_sha256":expected,
            "checks":["exact_access_application","exact_machine_policy","exact_d1_identity",
                      "exact_worker_versions","exact_service_and_owner_bindings"],
            "route_activation_verified":False,"service_credential_custody_verified":False,
            "provider_effect_adapter_available":False,"activation_allowed":False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--receipt",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    p = parser.parse_args()
    try:
        need(os.environ.get("GITHUB_REPOSITORY") == RELAY and os.environ.get("GITHUB_REPOSITORY_ID") == str(RELAY_ID)
             and os.environ.get("GITHUB_REF") == "refs/heads/main" and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
             and os.environ.get("PHASE") == "inventory", "CF_INVENTORY_PROTECTED_DISPATCH_REQUIRED")
        with p.receipt.open("rb") as f:
            raw_receipt = f.read(MAX_PLAN+1)
        need(0 < len(raw_receipt) <= MAX_PLAN,"CF_INVENTORY_PARENT_RECEIPT_MISSING")
        r = decode(raw_receipt)
        need(r.get("kind") == "watch_machine_exact_git_evidence_inventory_v1"
             and r.get("environment") == ENVIRONMENT and r.get("activation_allowed") is False
             and r.get("consumer_workflow_sha") == os.environ.get("GITHUB_WORKFLOW_SHA")
             and r.get("inventory_run_id") == os.environ.get("GITHUB_RUN_ID")
             and r.get("inventory_run_attempt") == os.environ.get("GITHUB_RUN_ATTEMPT"),
             "CF_INVENTORY_PARENT_RECEIPT_UNBOUND")
        now = time.time_ns()//1_000_000
        m = manifest(authenticated_gh,core_sha=r.get("core_manifest_sha"),expected_digest=r.get("manifest_sha256"),
                     artifact_id=r["relay"]["artifact_id"],now=now)
        need(m["custody_metadata_digest"] == r.get("custody_metadata_digest")
             and r.get("relay") == m["relay"] and r.get("expires_at_ms") == m["approval"]["expires_at_ms"],
             "CF_INVENTORY_PARENT_RECEIPT_UNBOUND")
        plan = os.environ.get("WATCH_MACHINE_CLOUDFLARE_METADATA_PLAN","").encode("utf-8")
        token = os.environ.get("WATCH_MACHINE_CLOUDFLARE_METADATA_READ_TOKEN","")
        result = inventory(plan,expected=m["custody_metadata_digest"],accepted_inventory_sha256=digest(raw_receipt),token=token)
        need(time.time_ns()//1_000_000 < m["approval"]["expires_at_ms"],"CF_INVENTORY_APPROVAL_EXPIRED")
        with p.output.open("xb") as f:
            f.write(canonical(result)+b"\n")
    except Denied as exc:
        print(str(exc),file=sys.stderr)
        return 2
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        print("CF_INVENTORY_UNAVAILABLE",file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

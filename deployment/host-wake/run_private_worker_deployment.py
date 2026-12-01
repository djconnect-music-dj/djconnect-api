"""Publish a verified, already closed private Worker version and confirm provider readback."""

import argparse
import base64
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
from urllib import parse, request

from consume_private_worker import CF_ID, UUID, WORKER, fresh, manifest, matches, pinned_main, time_ms
from prepare_private_worker import SECRETS
from verified_iphone_release import ReleaseRejected, canonical, decode, require, sha256

API = "https://api.cloudflare.com/client/v4"
MAX_RESULT = 2 * 1024 * 1024
QUEUE = "HOST_WAKE_CONSENT_QUEUE"
PREPARER = "HOST_WAKE_CONSENT_POLICY_PREPARER"


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class CloudflareReader:
    def __init__(self, account, token):
        require(matches(CF_ID, account) and token, "private_worker_provider_readback_missing")
        self.account = account
        self.token = token
        self.script = f"/accounts/{account}/workers/scripts/{WORKER}"
        self.worker = f"/accounts/{account}/workers/workers/{WORKER}"
        self.open = request.build_opener(request.ProxyHandler({}), NoRedirect()).open

    def fetch(self, path, body=None, *, method=None, content_type="application/json"):
        data = canonical(body) if body is not None and not isinstance(body, bytes) else body
        req = request.Request(API+path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token,
            "Content-Type": content_type,
        })
        with self.open(req,timeout=12) as res:
            data = res.read(MAX_RESULT+1)
            require(0 < len(data) <= MAX_RESULT, "private_worker_provider_response_bounds")
            return res.headers.get("Content-Type",""), data

    def result(self, path, body=None, **transport):
        _, data = self.fetch(path, body, **transport)
        # Provider metadata is never emitted. Parse the bounded response only.
        def unique(pairs):
            obj = dict(pairs)
            require(len(obj) == len(pairs), "private_worker_provider_duplicate_field")
            return obj
        value = json.loads(data,object_pairs_hook=unique)
        require(value.get("success") is True and "result" in value, "private_worker_provider_rejected")
        return value["result"], value.get("result_info") or {}

    def closed(self, expected_zones):
        worker, _ = self.result(self.worker)
        references = worker.get("references") or {}
        require(worker.get("name") == WORKER and matches(CF_ID, worker.get("id"))
                and all(references.get(kind) == [] for kind in ("dispatch_namespace_outbounds", "domains", "queues"))
                and type(references.get("workers")) is list
                and all(row.get("id") == worker["id"] and row.get("name") == WORKER for row in references["workers"])
                and type(references.get("durable_objects")) is list
                and all(row.get("worker_id") == worker["id"] and row.get("worker_name") == WORKER
                        for row in references["durable_objects"]), "private_worker_inbound_binding")
        flags,_ = self.result(self.script+"/subdomain")
        require(flags.get("enabled") is False and flags.get("previews_enabled") is False,
                "private_worker_public_subdomain")
        domains, info = self.result(f"/accounts/{self.account}/workers/domains?service={WORKER}")
        require(domains == [] and info.get("total_pages",0) <= 1, "private_worker_public_custom_domain")
        zones,info = self.result("/zones?"+parse.urlencode({"account.id":self.account,"per_page":50}))
        require(info.get("total_pages") == 1 and sorted(zone["id"] for zone in zones) == expected_zones,
                "private_worker_zone_scope")
        for zone in expected_zones:
            routes,info = self.result(f"/zones/{zone}/workers/routes")
            require(info.get("total_pages",0) <= 1 and
                    all(route.get("script") != WORKER for route in routes), "private_worker_public_route")
        schedules,_ = self.result(self.script+"/schedules")
        require(schedules.get("schedules") == [], "private_worker_scheduled_trigger")

    def active(self):
        value,_ = self.result(self.script+"/deployments?per_page=10")
        rows = value.get("deployments")
        require(isinstance(rows,list) and rows, "private_worker_rollback_missing")
        # Prefer provider time over trusting an undocumented ordering.
        dated = [(datetime.fromisoformat(row["created_on"]), row) for row in rows]
        require(all(instant.utcoffset() is not None for instant,_ in dated), "private_worker_provider_time")
        newest = max(instant for instant,_ in dated)
        latest = [row for instant,row in dated if instant == newest]
        require(len(latest) == 1, "private_worker_active_deployment_ambiguous")
        return deployment_identity(latest[0])

    def version(self, version, database, expected_sha, label=None):
        require(matches(UUID,version), "private_worker_version_identifier")
        worker,_ = self.result(self.worker)
        require(worker.get("name") == WORKER, "private_worker_provider_identity")
        info,_ = self.result(self.worker+"/versions/"+version+"?include=modules")
        bindings = info.get("bindings")
        require(info.get("id") == version and info.get("urls") == [] and type(bindings) is list
                and len(bindings) == len(SECRETS)+3 and info.get("main_module") == "operator-worker.js",
                "private_worker_runtime_bindings")
        actual = {item["name"]:item for item in bindings}
        require(set(actual) == {"DB",QUEUE,PREPARER,*SECRETS}
                and actual["DB"].get("type") == "d1"
                and actual["DB"].get("database_id",actual["DB"].get("id")) == database
                and actual["DB"].get("id",database) == database
                and actual[QUEUE].get("type") == "durable_object_namespace"
                and actual[QUEUE].get("class_name") == "HostWakeConsentJobQueue"
                and actual[QUEUE].get("script_name") in (None,WORKER)
                and actual[QUEUE].get("environment") in (None,"production")
                and actual[QUEUE].get("dispatch_namespace") is None
                and matches(CF_ID,actual[QUEUE].get("namespace_id"))
                and actual[PREPARER].get("type") == "service"
                and actual[PREPARER].get("service") == WORKER
                and actual[PREPARER].get("environment") in (None,"production")
                and actual[PREPARER].get("entrypoint") == "HostWakeConsentPolicyPreparer"
                and all(actual[key].get("type") == "secret_text" for key in SECRETS),
                "private_worker_runtime_binding_mismatch")
        modules = info.get("modules")
        require(type(modules) is list and len(modules) == 1
                and modules[0].get("name") == "operator-worker.js"
                and modules[0].get("content_type") == "application/javascript+module"
                and sha256(base64.b64decode(modules[0]["content_base64"],validate=True)) == expected_sha,
                "private_worker_version_content_mismatch")
        if label is not None:
            require((info.get("annotations") or {}).get("workers/message") == label
                    and info.get("compatibility_date") == "2026-08-22"
                    and info.get("compatibility_flags") == ["nodejs_compat"], "private_worker_version_readback")
        else:
            require(info.get("migration_tag") == "host-wake-consent-queue-v1",
                    "private_worker_rollback_namespace_uninitialized")
        return actual[QUEUE]["namespace_id"]


def deployment_identity(value):
    versions = value.get("versions")
    require(isinstance(versions,list) and len(versions) == 1
            and versions[0].get("percentage") == 100
            and matches(UUID, versions[0].get("version_id"))
            and matches(UUID, value.get("id")), "private_worker_active_version_ambiguous")
    return value["id"], versions[0]["version_id"]


class CloudflareWriter:
    def __init__(self, account, token):
        self.api = CloudflareReader(account,token)

    def upload(self, module, origin, message):
        require(matches(UUID,origin), "private_worker_version_identifier")
        result,_ = self.api.result(self.api.worker+"/versions?deploy=false", {
            "main_module": "operator-worker.js",
            "modules": [{"name": "operator-worker.js", "content_type": "application/javascript+module",
                         "content_base64": base64.b64encode(module).decode("ascii")}],
            "compatibility_date": "2026-08-22",
            "compatibility_flags": ["nodejs_compat"],
            "annotations": {"workers/message": message},
            "bindings": [{"name": name, "type": "inherit", "version_id": origin}
                         for name in ("DB",QUEUE,PREPARER,*SECRETS)],
        })
        candidate = result.get("id")
        require(matches(UUID,candidate) and origin != candidate, "private_worker_upload_unconfirmed")
        return candidate

    def route(self, version, message):
        require(matches(UUID,version), "private_worker_version_identifier")
        result,_ = self.api.result(self.api.script+"/deployments", {
            "strategy": "percentage",
            "versions": [{"percentage": 100, "version_id": version}],
            "annotations": {"workers/message": message},
            "code_update_strategy": {"mode": "immediate"},
        })
        active = deployment_identity(result)
        require(active[1] == version, "private_worker_deployment_response")
        return active


def publish(decision, module, reader, writer, fence):
    bundle_sha = sha256(module)
    p = decision["provider"]
    old = p["rollback_deployment_id"],p["rollback_version_id"]
    message = "DJConnect private Live Activity " + decision["source"]["sha"] + " " + bundle_sha

    reader.closed(p["zone_ids"])
    require(reader.active() == old,"private_worker_rollback_deployment_changed")
    namespace = reader.version(old[1],p["database_id"],p["rollback_worker_sha256"])
    fence()
    require(reader.active() == old,"private_worker_rollback_deployment_changed")
    candidate = writer.upload(module,old[1],message)
    require(reader.version(candidate,p["database_id"],bundle_sha,message) == namespace,
            "private_worker_queue_namespace_changed")
    reader.closed(p["zone_ids"])
    require(reader.active() == old,"private_worker_rollback_deployment_changed")
    fence()
    require(reader.active() == old,"private_worker_rollback_deployment_changed")

    try:
        active = writer.route(candidate,message)
        require(reader.active() == active and active[0] != old[0], "private_worker_deployment_readback")
        require(reader.version(candidate,p["database_id"],bundle_sha,message) == namespace,
                "private_worker_queue_namespace_changed")
        reader.closed(p["zone_ids"])
        require(reader.active() == active,
                "private_worker_live_module_readback")
        fence()
        return active,old
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        # A failed command can have committed. Roll back only our known exact
        # candidate, never unknown/concurrent operator activity. No retry.
        try:
            active = reader.active()
            if active[1] == candidate:
                recovered = writer.route(old[1],"Restore approved private Worker version")
                require(reader.active() == recovered,"private_worker_rollback_readback_failed")
                require(reader.version(old[1],p["database_id"],p["rollback_worker_sha256"]) == namespace,
                        "private_worker_rollback_readback_failed")
                reader.closed(p["zone_ids"])
                require(reader.active() == recovered,"private_worker_rollback_readback_failed")
            elif active != old:
                raise ReleaseRejected("private_worker_effect_uncertain")
        except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
            raise ReleaseRejected("private_worker_effect_or_rollback_uncertain") from None
        raise ReleaseRejected("private_worker_effect_failed_current_version_preserved_or_restored") from None


def deploy(stage, receipt_path, action_bindings):
    read_token, write_token = (os.environ.pop(key,"") for key in (
        "HOST_WAKE_PRIVATE_CLOUDFLARE_READ_TOKEN","HOST_WAKE_PRIVATE_CLOUDFLARE_API_TOKEN"))
    require(read_token and write_token and read_token != write_token, "private_worker_provider_custody_missing")
    pin = decode((stage/"staged.json").read_bytes())
    raw = (stage/"approved-manifest.json").read_bytes()
    m = manifest(raw,action_bindings[1],time_ms())
    require(pin.get("manifest_sha256") == sha256(raw)
            and pin.get("core_manifest_sha") == action_bindings[0]
            and pin.get("approval_transcript_sha256") == m["approval"]["transcript_sha256"],
            "private_worker_staged_manifest_changed")
    cfg = stage/"wrangler.closed.json"
    module = (stage/"operator-worker.js").read_bytes()
    require(pin.get("bundle_sha256") == sha256(module)
            and pin.get("config_sha256") == sha256(cfg.read_bytes()) == m["provider"]["version_config_sha256"],
            "private_worker_staged_bytes_changed")
    account = m["provider"]["account_id"]

    def fence():
        pinned_main(pin["core_manifest_sha"])
        fresh(m,time_ms())

    reader = CloudflareReader(account,read_token)
    writer = CloudflareWriter(account,write_token)
    active, old = publish(m,module,reader,writer,fence)
    receipt_path.write_bytes(canonical({"schema_version":1,"kind":"host_wake_private_worker_version_deployed",
        "source_sha":m["source"]["sha"],"artifact_id":m["source"]["artifact_id"],
        "apple_target_device":m["apple_release"]["target_device"],
        "archive_sha256":m["source"]["archive_sha256"],"core_manifest_sha":pin["core_manifest_sha"],
        "approval_transcript_sha256":pin["approval_transcript_sha256"],"bundle_sha256":pin["bundle_sha256"],
        "version_id":active[1],"deployment_id":active[0],"rollback_version_id":old[1],
        "private_provider_readback":"verified","public_dispatcher":False}))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stage",type=Path)
    cli.add_argument("receipt",type=Path)
    cli.add_argument("core_sha")
    cli.add_argument("artifact_id")
    args = cli.parse_args()
    try:
        deploy(args.stage.resolve(),args.receipt,(args.core_sha,args.artifact_id))
    except (ReleaseRejected,OSError,subprocess.SubprocessError,ValueError,KeyError,TypeError) as exc:
        raise SystemExit(str(exc) if isinstance(exc,ReleaseRejected) else "private_worker_deployment_rejected") from None

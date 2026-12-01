import base64
import copy
import io
from pathlib import Path
import tarfile
import unittest
import zipfile

from consume_private_worker import READBACK_FIELDS, WORKER, manifest, package, runtime_readback, zip_member
from prepare_private_worker import API_REPOSITORY, SECRETS
from run_private_worker_deployment import CloudflareReader, CloudflareWriter, PREPARER, QUEUE, publish
from verified_iphone_release import ReleaseRejected, canonical, decode, sha256


OLD_DEPLOYMENT = "00000000-0000-0000-0000-000000000001"
OLD_VERSION = "00000000-0000-0000-0000-000000000002"
NEW_DEPLOYMENT = "00000000-0000-0000-0000-000000000003"
NEW_VERSION = "00000000-0000-0000-0000-000000000004"
DATABASE = "00000000-0000-0000-0000-000000000005"
ACCOUNT = "a" * 32
SHA = "b" * 40
MODULE = b"// fixture Worker bytes\n"


def approved(value):
    value["approval"]["transcript_sha256"] = sha256(canonical({
        **{key: item for key, item in value.items() if key != "approval"},
        "approval_expires_at_ms": value["approval"]["expires_at_ms"],
    }))
    return canonical(value)


def inputs():
    return {"schema_version": 1, "kind": "host_wake_private_worker_version_deployment", "source": {
        "repository": API_REPOSITORY, "sha": SHA, "artifact_id": "10", "evidence_artifact_id": "11",
        "archive_sha256": "c" * 64, "artifact_run_id": "12", "final_run_id": "13",
    }, "provider": {"worker": WORKER, "account_id": ACCOUNT, "database_id": DATABASE,
        "database_name": "djconnect_api", "zone_ids": ["d" * 32], "version_config_sha256": "e" * 64,
        "rollback_deployment_id": OLD_DEPLOYMENT, "rollback_version_id": OLD_VERSION,
        "rollback_worker_sha256": "f" * 64, "public_dispatcher": False,
    }, "apple_release": {"target_device": "iphone", "run_id": "14", "release_assignment_sha256": "1" * 64}, "runtime": {
        "document_sha256": "2" * 64, "core_source_sha": "3" * 40, "core_final_run_id": "15", "expires_at_ms": 600,
    }, "custody": {"document_sha256": "4" * 64}, "approval": {"state": "APPROVED", "expires_at_ms": 500}}


class EvidenceTests(unittest.TestCase):
    def test_exact_approval_expiry_and_public_dispatcher(self):
        value = inputs()
        good = approved(value)
        self.assertEqual(manifest(good, "10", 499), value)
        with self.assertRaisesRegex(ReleaseRejected, "approval_expired"):
            manifest(good, "10", 500)
        with self.assertRaisesRegex(ReleaseRejected, "source_selection"):
            manifest(good, "11", 499)
        value["provider"]["account_id"] = "0" * 32
        with self.assertRaisesRegex(ReleaseRejected, "approval_missing"):
            manifest(canonical(value), "10", 499)
        value["provider"]["public_dispatcher"] = True
        with self.assertRaisesRegex(ReleaseRejected, "provider_selection"):
            manifest(approved(value), "10", 499)

    def test_apple_target_is_closed_and_bound_to_the_exact_approval(self):
        value = inputs()
        original = approved(value)
        value["apple_release"]["target_device"] = "ipad-mini"
        with self.assertRaisesRegex(ReleaseRejected, "approval_missing"):
            manifest(canonical(value), "10", 499)
        self.assertNotEqual(approved(value), original)
        self.assertEqual(manifest(approved(value), "10", 499)["apple_release"]["target_device"], "ipad-mini")
        for target in ("ipad", "ipad-pro", "watchos", "android", ["ipad-mini"]):
            value["apple_release"]["target_device"] = target
            with self.subTest(target=target), self.assertRaisesRegex(ReleaseRejected, "evidence_selection"):
                manifest(approved(value), "10", 499)

    def test_current_distinct_ha_runtime_and_exact_source_only(self):
        value = inputs()
        record = {**{field: sha256(field.encode()) for field in READBACK_FIELDS}, "schema_version": 1,
            "kind": "host_wake_ha_dev_runtime_readback", "target": "ha-dev", "observed_at_ms": 490,
            "expires_at_ms": 600, "core_source_sha": value["runtime"]["core_source_sha"]}
        raw = canonical(record)
        value["runtime"]["document_sha256"] = sha256(raw)
        self.assertEqual(runtime_readback(raw, value, 499), record)
        with self.assertRaisesRegex(ReleaseRejected, "runtime_unavailable"):
            runtime_readback(raw, value, 600)
        record["target"] = "home_assistant_pi5"
        raw = canonical(record)
        value["runtime"]["document_sha256"] = sha256(raw)
        with self.assertRaisesRegex(ReleaseRejected, "runtime_unavailable"):
            runtime_readback(raw, value, 499)

    def test_archived_worker_bytes_and_only_approved_binding_mutations(self):
        value = inputs()
        config_path = Path(__file__).parents[2] / "coordinator/host-app-wake-receiving/operator-consent/wrangler.closed.jsonc"
        config = decode(config_path.read_bytes())
        config["main"] = "operator-worker.js"
        expected = canonical({**config, "account_id": ACCOUNT, "no_bundle": True, "d1_databases": [{
            "binding": "DB", "database_id": DATABASE, "database_name": "djconnect_api",
        }]})
        value["provider"]["version_config_sha256"] = sha256(expected)
        packed_config = canonical(config)
        report = canonical({"activation_allowed": False, "status": "BLOCKED", "api_final_run_id": 13,
            "verified_iphone_release": None, "protected_custody_readback_sha256": None,
            "worker": {"source_sha": SHA, "bundle_sha256": sha256(MODULE), "closed_config_sha256": sha256(packed_config),
                       "receiving_schema_sha256": "5" * 64, "wrangler_version": "4.168.0"}})
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for name, data in {"operator-worker.js": MODULE, "wrangler.closed.json": packed_config,
                               "prerequisites.json": report}.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        body = stream.getvalue()
        value["source"]["archive_sha256"] = sha256(body)
        proof = canonical({"schema_version": 1, "kind": "host_wake_private_worker_artifact", "activation_allowed": False,
            "repository": API_REPOSITORY, "source_sha": SHA, "final_run_id": "13", "artifact_id": "10",
            "artifact_sha256": sha256(body)})
        self.assertEqual(package(body, proof, value)[:2], (MODULE, expected))
        value["provider"]["database_id"] = NEW_VERSION
        with self.assertRaisesRegex(ReleaseRejected, "version_config"):
            package(body, proof, value)
        wrapped = io.BytesIO()
        with zipfile.ZipFile(wrapped, "w") as archive:
            archive.writestr("worker.tar.gz", body)
        archive = wrapped.getvalue()
        self.assertEqual(zip_member(archive,"worker.tar.gz","sha256:" + sha256(archive)), body)
        with self.assertRaisesRegex(ReleaseRejected, "outer_digest"):
            zip_member(archive,"worker.tar.gz","sha256:" + "0" * 64)


class ProviderTests(unittest.TestCase):
    def test_provider_readback_requires_closed_version_exact_bindings_and_module_bytes(self):
        reader = CloudflareReader(ACCOUNT, "fixture-read-only")
        payload = {"id": NEW_VERSION, "urls": [], "main_module": "operator-worker.js", "bindings": [
            {"name": "DB", "type": "d1", "database_id": DATABASE},
            {"name": QUEUE, "type": "durable_object_namespace", "class_name": "HostWakeConsentJobQueue", "namespace_id": ACCOUNT},
            {"name": PREPARER, "type": "service", "service": WORKER, "entrypoint": "HostWakeConsentPolicyPreparer"},
            *[{"name": key, "type": "secret_text"} for key in SECRETS],
        ], "modules": [{"name": "operator-worker.js", "content_type": "application/javascript+module",
                        "content_base64": base64.b64encode(MODULE).decode()}],
            "annotations": {"workers/message": "Approved"}, "compatibility_date": "2026-08-22",
            "compatibility_flags": ["nodejs_compat"]}
        reader.result = lambda path: ((payload if "?include=modules" in path else {"name": WORKER}), {})
        reader.version(NEW_VERSION, DATABASE, sha256(MODULE), "Approved")
        for patch in ({"urls": ["https://preview.example"]}, {"modules": []},
                      {"bindings": [{**payload["bindings"][0], "id": OLD_VERSION}, *payload["bindings"][1:]]}):
            with self.subTest(patch=patch):
                altered = {**copy.deepcopy(payload), **patch}
                reader.result = lambda path: ((altered if "?include=modules" in path else {"name": WORKER}), {})
                with self.assertRaises(ReleaseRejected):
                    reader.version(NEW_VERSION, DATABASE, sha256(MODULE), "Approved")

    def test_provider_closure_rejects_an_inbound_dispatcher_binding(self):
        reader = CloudflareReader(ACCOUNT, "fixture-read-only")
        zone = "d" * 32
        worker = {
            "id": ACCOUNT,
            "name": WORKER,
            "references": {
                "dispatch_namespace_outbounds": [], "domains": [], "queues": [],
                "workers": [{"id": ACCOUNT, "name": WORKER}],
                "durable_objects": [{"worker_id": ACCOUNT, "worker_name": WORKER}],
            },
        }
        provider = {
            reader.worker: (worker, {}),
            reader.script + "/subdomain": ({"enabled": False, "previews_enabled": False}, {}),
            f"/accounts/{ACCOUNT}/workers/domains?service={WORKER}": ([], {}),
            f"/zones?account.id={ACCOUNT}&per_page=50": ([{"id": zone}], {"total_pages": 1}),
            f"/zones/{zone}/workers/routes": ([], {}),
            reader.script + "/schedules": ({"schedules": []}, {}),
        }
        reader.result = provider.__getitem__
        reader.closed([zone])
        worker["references"]["workers"].append({"id": "1" * 32, "name": "djconnect-api"})
        with self.assertRaisesRegex(ReleaseRejected, "inbound_binding"):
            reader.closed([zone])

    def test_failure_after_switch_restores_exact_rollback_only(self):
        calls = []
        state = [OLD_DEPLOYMENT, OLD_VERSION]

        class Reader:
            def active(self):
                return tuple(state)

            def closed(self, zones):
                if state[1] == NEW_VERSION:
                    raise ReleaseRejected("closure_changed")

            def version(self, version, database, digest, label=None):
                calls.append(("verified", version))
                return ACCOUNT

        class Writer:
            def upload(self, module, origin, message):
                calls.append(("upload", origin))
                return NEW_VERSION

            def route(self, version, message):
                calls.append(("route", version))
                state[:] = NEW_DEPLOYMENT, version
                return tuple(state)

        with self.assertRaisesRegex(ReleaseRejected, "preserved_or_restored"):
            publish(inputs(), MODULE, Reader(), Writer(), lambda: None)
        self.assertEqual(state[1], OLD_VERSION)
        self.assertEqual(calls, [("verified", OLD_VERSION), ("upload", OLD_VERSION), ("verified", NEW_VERSION),
                                ("route", NEW_VERSION), ("verified", NEW_VERSION), ("route", OLD_VERSION),
                                ("verified", OLD_VERSION)])

    def test_version_upload_only_inherits_approved_explicit_version(self):
        writer = CloudflareWriter(ACCOUNT, "fixture-writer")

        def api(path, body):
            self.assertTrue(path.endswith(f"/workers/workers/{WORKER}/versions?deploy=false"))
            self.assertEqual(base64.b64decode(body["modules"][0]["content_base64"]), MODULE)
            self.assertEqual({row["name"] for row in body["bindings"]}, {"DB", QUEUE, PREPARER, *SECRETS})
            self.assertTrue(all(row["type"] == "inherit" and row["version_id"] == OLD_VERSION
                                and set(row) == {"name", "type", "version_id"} for row in body["bindings"]))
            self.assertNotIn("migrations", body)
            return {"id": NEW_VERSION}, {}

        writer.api.result = api
        self.assertEqual(writer.upload(MODULE, OLD_VERSION, "Approved"), NEW_VERSION)

    def test_drifted_rollback_fences_every_write(self):
        deployed = type("Drifted", (), {"closed": lambda self, zones: None,
                                       "active": lambda self: (NEW_DEPLOYMENT, OLD_VERSION)})()
        with self.assertRaisesRegex(ReleaseRejected, "rollback_deployment_changed"):
            publish(inputs(), MODULE, deployed, None, lambda: None)

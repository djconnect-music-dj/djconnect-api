from pathlib import Path
import unittest
from unittest.mock import Mock

from bootstrap_private_rollback import MIGRATION, QUEUE_BINDING, approved, payload, publish
from run_private_worker_deployment import WORKER
from verified_iphone_release import ReleaseRejected, canonical, sha256

MODULE = (Path(__file__).parent / "deny-only-worker.js").read_bytes()
SOURCE = "a" * 40
ZONE = "b" * 32
VERSION = "aaaaaaaa-aaaa-4444-8444-aaaaaaaaaaaa"
DEPLOYMENT = "bbbbbbbb-bbbb-4444-8444-bbbbbbbbbbbb"


def decision():
    return {"schema_version": 1, "kind": "host_wake_private_deny_only_baseline", "source_sha": SOURCE,
            "worker": WORKER, "account_id": "c" * 32, "zones": [ZONE], "module_sha256": sha256(MODULE)}


class BootstrapRollbackTests(unittest.TestCase):
    def test_exact_deny_only_bytes_and_approval_expiry(self):
        value = decision()
        transcript = sha256(canonical({**value, "approval_expires_at_ms": 600}))
        raw = canonical({**value, "approval": {"state": "APPROVED", "transcript_sha256": transcript, "expires_at_ms": 600}})
        self.assertEqual(approved(raw, SOURCE, MODULE, 599)["module_sha256"], sha256(MODULE))
        with self.assertRaisesRegex(ReleaseRejected, "approval_missing"):
            approved(raw, SOURCE, MODULE, 600)
        with self.assertRaisesRegex(ReleaseRejected, "manifest_mismatch"):
            approved(raw, SOURCE, MODULE + b"\n", 599)

    def test_only_empty_closed_worker_can_upload(self):
        reader = Mock(worker="/fixed-worker", script="/fixed-script")
        reader.result.side_effect = [([{"id": VERSION}], {}), ({"deployments": []}, {})]
        writer = Mock()
        with self.assertRaisesRegex(ReleaseRejected, "worker_not_empty"):
            publish(decision(), MODULE, reader, writer, Mock())
        writer.api.result.assert_not_called()
        writer.route.assert_not_called()

    def test_upload_named_queue_only_and_verify_sole_active_version(self):
        plan = payload(MODULE, sha256(MODULE))
        self.assertEqual(plan["bindings"], [QUEUE_BINDING])
        self.assertEqual(plan["migrations"], MIGRATION)
        content = {**plan, "id": VERSION, "urls": []}
        active = {**content, "migration_tag": MIGRATION["new_tag"],
                  "bindings": [{**QUEUE_BINDING, "namespace_id": "d" * 32}]}
        reader = Mock(worker="/fixed-worker", script="/fixed-script")
        reader.result.side_effect = [([], {}), ({"deployments": []}, {}), (content, {}),
                                     ([{"id": VERSION}], {}), ({"deployments": []}, {}), (active, {})]
        reader.active.return_value = (DEPLOYMENT, VERSION)
        writer = Mock()
        writer.api.worker = reader.worker
        writer.api.result.return_value = ({"id": VERSION}, {})
        writer.route.return_value = (DEPLOYMENT, VERSION)
        self.assertEqual(publish(decision(), MODULE, reader, writer, Mock()), (DEPLOYMENT, VERSION))
        writer.api.result.assert_called_once_with("/fixed-worker/versions?deploy=false", plan)
        writer.route.assert_called_once()
        self.assertEqual(reader.closed.call_count, 3)

from email import policy
from email.parser import BytesParser
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from bootstrap_private_rollback import MIGRATION, QUEUE_BINDING, approved, dispatch, payload, publish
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
        reader.result.side_effect = [([], {}), ({"deployments": []}, {}), (active, {})]
        reader.active.return_value = (DEPLOYMENT, VERSION)
        writer = Mock()
        writer.api.script = reader.script
        writer.api.result.return_value = ({"id": WORKER, "migration_tag": MIGRATION["new_tag"]}, {})
        self.assertEqual(publish(decision(), MODULE, reader, writer, Mock()), (DEPLOYMENT, VERSION))
        writer.api.result.assert_called_once()
        (path, body), options = writer.api.result.call_args
        self.assertEqual(path, "/fixed-script")
        self.assertEqual(options["method"], "PUT")
        parsed = BytesParser(policy=policy.default).parsebytes(
            f"Content-Type: {options['content_type']}\r\n\r\n".encode("ascii") + body)
        metadata_part, module_part = list(parsed.iter_parts())
        self.assertEqual(metadata_part.get_param("name", header="Content-Disposition"), "metadata")
        self.assertEqual(json.loads(metadata_part.get_content()), {key: value for key, value in plan.items() if key != "modules"})
        self.assertEqual(module_part.get_filename(), "operator-worker.js")
        self.assertEqual(module_part.get_content_type(), "application/javascript+module")
        self.assertEqual(module_part.get_payload(decode=True), MODULE)
        writer.route.assert_not_called()
        self.assertEqual(reader.closed.call_count, 2)

    def test_provider_failure_never_shows_url_or_payload(self):
        provider_error = HTTPError("https://provider.invalid/private", 403, "secret", {},
                                   io.BytesIO(b'{"errors":[{"message":"sensitive data","code":9109}]}'))
        reader = Mock()
        reader.closed.side_effect = provider_error
        writer = Mock()
        with self.assertRaisesRegex(ReleaseRejected, r"^cloudflare_closed_worker_readback: HTTP 403, provider code 9109$"):
            publish(decision(), MODULE, reader, writer, Mock())
        writer.api.result.assert_not_called()

    def test_verify_only_uses_reader_without_writing_or_creating_receipt(self):
        value = decision()
        transcript = sha256(canonical({**value, "approval_expires_at_ms": 600}))
        raw = canonical({**value, "approval": {"state": "APPROVED", "transcript_sha256": transcript, "expires_at_ms": 600}})
        protection = canonical({"name": "host-wake-private-workers-production",
                                "deployment_branch_policy": {"protected_branches": True},
                                "protection_rules": [{"type": "required_reviewers", "reviewers": [{}]}]})
        args = SimpleNamespace(core_sha="e" * 40, source_sha=SOURCE, output=Mock(), verify_only=True)
        with patch.dict(os.environ, {"HOST_WAKE_PRIVATE_CLOUDFLARE_READ_TOKEN": "synthetic-reader"}, clear=True), \
             patch("bootstrap_private_rollback.pinned_main"), patch("bootstrap_private_rollback.time_ms", return_value=599), \
             patch("bootstrap_private_rollback.gh", side_effect=[raw, protection]), \
             patch("bootstrap_private_rollback.CloudflareReader") as reader, \
             patch("bootstrap_private_rollback.CloudflareWriter") as writer, \
             patch("bootstrap_private_rollback.preflight") as preflight, patch("builtins.print"):
            dispatch(args)
        preflight.assert_called_once_with(reader.return_value, [ZONE])
        writer.assert_not_called()
        args.output.write_bytes.assert_not_called()

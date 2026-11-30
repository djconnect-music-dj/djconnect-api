from pathlib import Path
import unittest

from prepare_private_worker import (
    API_REPOSITORY, CUSTODY_DIGESTS, FINAL_WORKFLOW, OPERATOR,
    check_custody_metadata, closed_worker_config, verify_api_final,
)
from verified_iphone_release import ReleaseRejected, canonical, sha256


class PrivateWorkerPreflightTests(unittest.TestCase):
    def test_exact_main_final_only(self):
        candidate = "a" * 40
        final = dict(id=201, head_sha=candidate, head_branch="main", event="workflow_run",
                     path=FINAL_WORKFLOW, status="completed", conclusion="success",
                     repository={"full_name": API_REPOSITORY},
                     head_repository={"full_name": API_REPOSITORY})
        verify_api_final(candidate, 201, lambda _: canonical(final))
        for changed in ({"head_sha": "b" * 40}, {"event": "workflow_dispatch"},
                        {"conclusion": "failure"}, {"head_repository": {"full_name": "other/repo"}}):
            with self.assertRaisesRegex(ReleaseRejected, "api_final_not_verified"):
                verify_api_final(candidate, 201, lambda _: canonical({**final, **changed}))

    def test_closed_config_cannot_add_routes_or_custody(self):
        root = Path(__file__).resolve().parents[2]
        config = closed_worker_config((root / OPERATOR / "wrangler.closed.jsonc").read_bytes())
        for changed in ({"workers_dev": True}, {"routes": ["unapproved.example"]},
                        {"preview_urls": True}, {"d1_databases": []}):
            with self.assertRaisesRegex(ReleaseRejected, "private_worker_configuration_drift"):
                closed_worker_config(canonical({**config, **changed}))

    def test_redacted_custody_does_not_accept_credentials_or_mismatched_release(self):
        data = {"schema_version": 1, **{
            key: sha256(key.encode()) for key in CUSTODY_DIGESTS
        }}
        worker = {"receiving_schema_sha256": data["database_schema_sha256"]}
        iphone = {"signed_environment_receipt_sha256": data["signed_environment_receipt_sha256"]}
        self.assertEqual(check_custody_metadata(data, worker, iphone), sha256(canonical(data)))
        for additions in ({"credential": "untrusted"},
                          {"database_schema_sha256": "0" * 64},
                          {"core_verify_spki_sha256": data["api_verify_spki_sha256"]},
                          {"signed_environment_receipt_sha256": "f" * 64}):
            with self.assertRaises(ReleaseRejected):
                check_custody_metadata({**data, **additions}, worker, iphone)

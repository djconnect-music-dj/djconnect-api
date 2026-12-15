import io
import json
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request
from urllib.parse import parse_qs, urlsplit

from ingest_project_release import _READBACK
from project_release_catalog_writer import _WRITE
from project_release_writer_port import _get_json, catalog_writer_port
from verified_iphone_release import ReleaseRejected, canonical, sha256


class WriterPort(unittest.TestCase):
    def test_http_rejection_reports_only_fixed_category(self):
        for destination, status, expected in (
            ("issuer", 401, "project_catalog_issuer_rejected"),
            ("relay", 403, "project_catalog_relay_forbidden"),
            ("relay", 503, "project_catalog_relay_rejected"),
        ):
            with self.subTest(destination=destination, status=status):
                request = Request("https://example.test")
                body = io.BytesIO(b"private response data")
                error = HTTPError(request.full_url, status, "private reason", {}, body)
                opener = Mock()
                opener.open.side_effect = error
                with self.assertRaisesRegex(ReleaseRejected, "^" + expected + "$"):
                    _get_json(opener, request, 1024, destination)
                self.assertTrue(body.closed)

    def test_exact_body_uses_a_fresh_audience_and_sends_only_supported_operations(self):
        requests = []
        authority = "1" * 64
        digest = "2" * 64

        def receive(opener, request, _limit, destination):
            self.assertEqual(opener.addheaders, [("User-Agent", "DJConnect-Project-Release-Catalog/1.0")])
            self.assertEqual(destination, "issuer" if request.get_method() == "GET" else "relay")
            requests.append(request)
            if request.get_method() == "GET":
                self.assertEqual(request.headers["Authorization"], "Bearer " + "T" * 20)
                return {"value": "a.b.c"}
            self.assertEqual(request.headers["Authorization"], "Bearer a.b.c")
            self.assertEqual(request.full_url, "https://api.djconnect.dev/v1/internal/apple-project-release-catalog")
            return {"results": [{"descriptor_digest": digest}]}

        with patch("project_release_writer_port._get_json", side_effect=receive):
            port = catalog_writer_port("https://pipelines.actions.githubusercontent.com/job?api-version=1", "T" * 20)
            raw = canonical([{"descriptor": "{}", "provenance_digest": digest, "family": "stripped"}]).decode("ascii")
            port(_WRITE,[raw,authority,1])
            port(_READBACK,[authority,canonical([digest]).decode("ascii")])
        self.assertEqual(len(requests),4)
        for issuer, relay in ((requests[0],requests[1]),(requests[2],requests[3])):
            values = parse_qs(urlsplit(issuer.full_url).query)
            self.assertEqual(values["audience"],["urn:djconnect:project-release-catalog:v1:" + sha256(relay.data)])
            self.assertNotIn("sql",json.loads(relay.data))
        self.assertEqual(json.loads(requests[1].data),{"operation":"commit","authority":authority,"rows":[
            {"descriptor":"{}","provenance_digest":digest}
        ]})
        self.assertEqual(json.loads(requests[3].data),{"operation":"readback","authority":authority,"digests":[digest]})

    def test_rejects_unspecified_statements_and_foreign_issuers_before_network(self):
        with patch("project_release_writer_port._get_json") as receive:
            port = catalog_writer_port("https://foreign.example/job","T"*20)
            with self.assertRaises(ReleaseRejected):
                port("DELETE FROM other_table", [])
            with self.assertRaises(ReleaseRejected):
                port(_READBACK,["1"*64,'["' + "2"*64 + '"]'])
            receive.assert_not_called()

    def test_production_gate_stays_separate_from_existing_reader(self):
        path = Path(__file__).resolve().parents[2] / ".github/workflows/ingest-project-release.yml"
        authorize, publish = path.read_text().split("  publish:\n", 1)
        self.assertIn("environment: project-release-catalog-production", authorize)
        self.assertNotIn("id-token", authorize)
        self.assertIn("needs.authorize.outputs.enabled == 'true'", publish)
        self.assertIn("environment: host-wake-distribution-catalog-production", publish)
        self.assertIn("permission-actions: read", publish)
        self.assertNotIn("D1_API_TOKEN", publish)
        self.assertIn("HOST_WAKE_DISTRIBUTION_GITHUB_APP_PRIVATE_KEY", publish)
        script = "\n".join(line[10:] for line in authorize.split("        run: |\n", 1)[1].splitlines())
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for event, gate, digest, expected_status, expected_enabled in (
                ("schedule", "0", "a" * 64, 0, False),
                ("workflow_dispatch", "0", "a" * 64, 1, False),
                ("schedule", "1", "invalid", 1, False),
                ("schedule", "1", "a" * 64, 0, True),
            ):
                output.write_text("")
                result = subprocess.run(["bash", "-c", script], env={
                    "PATH": "/usr/bin:/bin",
                    "GITHUB_EVENT_NAME": event,
                    "GITHUB_OUTPUT": str(output),
                    "PROJECT_RELEASE_CATALOG_WRITE_ENABLED": gate,
                    "PROJECT_RELEASE_CATALOG_POLICY_SHA256": digest,
                    "PROJECT_RELEASE_CATALOG_AUTHORITY": "b" * 64,
                }, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, expected_status)
                self.assertEqual("enabled=true" in output.read_text(), expected_enabled)

    def test_python_and_worker_use_identical_fixed_statements(self):
        source = (Path(__file__).resolve().parents[2] /
                  "src/native-push/project-release-writer-storage.ts").read_text()
        for name,sql in (("commitProjectCatalogSql",_WRITE),("readProjectCatalogSql",_READBACK)):
            actual = source.split(f"export const {name} = `",1)[1].split("`;",1)[0]
            self.assertEqual(actual.strip(),sql.strip())


if __name__ == "__main__":
    unittest.main()

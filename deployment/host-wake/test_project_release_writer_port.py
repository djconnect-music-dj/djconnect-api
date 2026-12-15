import json
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from ingest_project_release import _READBACK
from project_release_catalog_writer import _WRITE
from project_release_writer_port import catalog_writer_port
from verified_iphone_release import ReleaseRejected, canonical, sha256


class WriterPort(unittest.TestCase):
    def test_exact_body_uses_a_fresh_audience_and_sends_only_supported_operations(self):
        requests = []
        authority = "1" * 64
        digest = "2" * 64

        def receive(_opener, request, _limit):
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

    def test_python_and_worker_use_identical_fixed_statements(self):
        source = (Path(__file__).resolve().parents[2] /
                  "src/native-push/project-release-writer-storage.ts").read_text()
        for name,sql in (("commitProjectCatalogSql",_WRITE),("readProjectCatalogSql",_READBACK)):
            actual = source.split(f"export const {name} = `",1)[1].split("`;",1)[0]
            self.assertEqual(actual.strip(),sql.strip())


if __name__ == "__main__":
    unittest.main()

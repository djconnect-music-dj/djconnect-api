from base64 import b64encode
from dataclasses import replace
from unittest import TestCase

import read_private_stage_content as reader
from consume_watch_machine_production import Denied, canonical, digest
from test_watch_cloudflare_metadata import Response, uid


class ContentReaderTests(TestCase):
    def setUp(self):
        self.body = b"export default { fetch() { return new Response(null, {status:404}) } };\n"
        self.rows = tuple(reader.Pin(role, str(i)*32, uid(i), digest(self.body))
                          for i, role in enumerate(reader.PRIVATE_MODULES, start=1))
        self.account = "a"*32
        self.token = "mock-read-only-injected-bearer"
        self.calls = []
        self.mode = ""

    def connection(self, host, timeout):
        self.assertEqual((host,timeout),("api.cloudflare.com",12))
        fixture = self

        class Conn:
            def request(self, method, path, headers):
                fixture.assertEqual(method,"GET")
                fixture.assertEqual(headers["Authorization"],"Bearer "+fixture.token)
                fixture.calls.append(path)

            def getresponse(self):
                pin = fixture.rows[len(fixture.calls)-1]
                fixture.assertTrue(fixture.calls[-1].endswith(f"/workers/{pin.worker_id}/versions/{pin.version_id}?include=modules"))
                name = reader.PRIVATE_MODULES[pin.role]
                part = {"name":name,"content_type":"application/javascript+module",
                        "content_base64":b64encode(fixture.body).decode()}
                item = {"id":pin.version_id,"main_module":name,"urls":[],"modules":[part]}
                if fixture.mode == "wrong_bytes":
                    part["content_base64"] = b64encode(b"altered").decode()
                if fixture.mode == "extra_module":
                    item["modules"].append(part.copy())
                if fixture.mode == "wrong_version":
                    item["id"] = uid(99)
                if fixture.mode == "public_url":
                    item["urls"] = ["https://fixture.invalid"]
                if fixture.mode == "redirect":
                    return Response(item, status=302, headers={"Location":"https://fixture.invalid"})
                return Response(item)

            def close(self):
                pass

        return Conn()

    def inspect(self, **changes):
        config = dict(account=self.account,rows=self.rows,token=self.token,connection=self.connection,
                      assert_custody=lambda account,rows,token:(account,rows,token)==(self.account,self.rows,self.token))
        return reader.read_exact_versions(**(config | changes))

    def test_only_exact_private_modules_are_returned_as_digests(self):
        results = self.inspect()
        self.assertEqual(results,tuple(reader.Proof(p.role,p.version_id,p.module_sha256) for p in self.rows))
        self.assertEqual(len(self.calls),2)
        self.assertNotIn(self.token,repr(results))
        self.assertNotIn("export default",repr(results))

    def test_no_scope_guessing_or_unattested_provider_request(self):
        for rows in (self.rows[:1],self.rows[::-1],(replace(self.rows[0],worker_id="../unsafe"),self.rows[1])):
            with self.assertRaisesRegex(Denied,"PINS_INVALID"):
                self.inspect(rows=rows)
        with self.assertRaisesRegex(Denied,"CUSTODY_UNVERIFIED"):
            self.inspect(assert_custody=lambda *_:False)
        self.assertEqual(self.calls,[])

    def test_invalid_module_version_redirect_and_public_preview_are_refused(self):
        for mode in ("wrong_bytes","extra_module","wrong_version","public_url","redirect"):
            with self.subTest(mode=mode), self.assertRaises(Denied):
                self.mode=mode
                self.calls.clear()
                self.inspect()
            self.assertEqual(len(self.calls),1)

    def test_withdrawn_custody_stops_after_first_private_read(self):
        with self.assertRaisesRegex(Denied,"CUSTODY_UNVERIFIED"):
            self.inspect(assert_custody=lambda *_:not self.calls)
        self.assertEqual(len(self.calls),1)

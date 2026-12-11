import unittest
from base64 import urlsafe_b64decode

from consume_watch_machine_production import Denied, canonical, decode, digest
from issue_watch_edge_custody_lease import CERT_PATH, PREFIX, _enc, issue
import test_read_watch_edge_principal as principal_fixture


class WatchEdgeLeaseContractTest(unittest.TestCase):
    def setUp(self):
        self.fixture = principal_fixture.ObserveWatchEdgePrincipalTest()
        self.fixture.setUp()
        self.key = {"kid":"local-public-key","alg":"RS256","kty":"RSA","use":"sig","e":"AQAB",
                    "n":_enc(b"\x80"+b"\x00"*254+b"\x01")}
        self.rows = [self.key]
        self.sent = []
        self.status = 200
        self.key_body_read = 0

    def connection(self, host, timeout):
        outer = self
        class Connection:
            def request(self, method, path, headers):
                outer.assertEqual((host,timeout,method,path),("fixture.cloudflareaccess.com",4,"GET",CERT_PATH))
                outer.assertNotIn("Authorization",headers)
            def getresponse(self):
                return self
            @property
            def status(self):
                return outer.status
            def getheader(self, name, default):
                return {"Content-Type":"application/json","Location":"https://unexpected.invalid"}.get(name,default)
            def read(self, size):
                outer.key_body_read += 1
                return canonical({"keys":outer.rows})[:size]
            def close(self):
                pass
        return Connection()

    def signer(self, frame):
        self.sent.append(frame)
        return b"x"*64

    def issue(self, **overrides):
        f = self.fixture
        raw = canonical(f.pin)
        args = dict(approved_pins_sha256=digest(raw), access_read_token="private-read-only-fixture-token",
                    is_approved_current=lambda value:value == digest(raw),sign=self.signer,
                    api_connection=f.connection,key_connection=self.connection,clock=lambda:f.now)
        return issue(raw, **(args | overrides))

    def test_domain_separated_frame_exact_canonical_verifier_protocol(self):
        out = self.issue()
        body = urlsafe_b64decode(out["payload"]+"="*((-len(out["payload"]))%4))
        self.assertEqual(self.sent,[PREFIX+body])
        obj=decode(body)
        self.assertEqual(canonical(obj),body)
        self.assertEqual(obj["keys"],[self.key])
        self.assertEqual(obj["kind"],"watch_machine_edge_custody_lease_v1")
        self.assertEqual(obj["permit"]["expiresAtMs"],self.fixture.now+15000)
        self.assertEqual(self.fixture.calls,[self.fixture.app,self.fixture.policy,self.fixture.token]*4)
        self.assertEqual(out["signature"],_enc(b"x"*64))

    def test_redirect_not_read_or_signed(self):
        self.status=302
        with self.assertRaises(Denied):
            self.issue()
        self.assertEqual(self.key_body_read,0)
        self.assertEqual(self.sent,[])

    def test_unmatched_rsa_curve_secret_injection_or_duplicate_not_signed(self):
        for rows in ([self.key|{"kty":"EC"}], [self.key|{"d":"not-public"}], [self.key,self.key], [self.key|{"n":"AA"}]):
            self.rows=rows
            with self.subTest(rows=len(rows)),self.assertRaises(Denied):
                self.issue()
        self.assertEqual(self.sent,[])

    def test_withdrawn_approval_and_wrong_signer_output_do_not_return_lease(self):
        checks=iter((True,True,False))
        with self.assertRaisesRegex(Denied,"CF_EDGE_LEASE_APPROVAL_NOT_CURRENT"):
            self.issue(is_approved_current=lambda _:next(checks))
        with self.assertRaisesRegex(Denied,"CF_EDGE_LEASE_SIGNER_UNAVAILABLE"):
            self.issue(sign=lambda _:b"DER")

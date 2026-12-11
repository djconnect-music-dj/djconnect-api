import unittest

from consume_watch_machine_production import Denied, canonical, digest
from read_watch_cloudflare_metadata import PREFIX
from read_watch_edge_principal import EDGE, observe
from test_watch_cloudflare_metadata import Response, uid


class ObserveWatchEdgePrincipalTest(unittest.TestCase):
    def setUp(self):
        self.now = 1800000000000
        self.pin = {
            "kind": "watch_edge_principal_pins_v1", "account_id": "a"*32,
            "application": {"id": uid(1), "audience": "b"*64, "domain": EDGE},
            "policy_id": uid(2), "service_token_id": uid(3),
            "client_id": "c"*32 + ".access", "issuer": "https://fixture.cloudflareaccess.com",
            "release_sha256": "d"*64,
        }
        root = PREFIX+"/accounts/"+self.pin["account_id"]+"/access"
        self.app = root+"/apps/"+uid(1)
        self.policy = self.app+"/policies/"+uid(2)
        self.token = root+"/service_tokens/"+uid(3)
        self.rows = {
            self.app: {"id":uid(1),"type":"self_hosted","aud":"b"*64,"domain":EDGE,"policies":[{"id":uid(2)}]},
            self.policy: {"id":uid(2),"decision":"non_identity",
                          "include":[{"service_token":{"token_id":uid(3)}}],"require":[],"exclude":[]},
            self.token: {"id":uid(3),"client_id":self.pin["client_id"],"enabled":True,
                         "expires_at":"2030-01-01T00:00:00Z","updated_at":"2020-01-01T00:00:00Z"},
        }
        self.calls = []
        self.after = None

    def connection(self, host, timeout):
        outer = self
        class Connection:
            def request(self, method, path, headers):
                outer.assertEqual((host,timeout,method),("api.cloudflare.com",12,"GET"))
                outer.assertEqual(headers["Authorization"],"Bearer private-read-only-fixture-token")
                outer.assertIn(path,outer.rows)
                outer.calls.append(path)
                self.path = path
            def getresponse(self):
                return Response(outer.rows[self.path] if len(outer.calls) < 6 or outer.after is None else outer.after)
            def close(self):
                pass
        return Connection()

    def inspect(self, **overrides):
        raw = canonical(self.pin)
        args = {"approved_pins_sha256": digest(raw), "access_read_token": "private-read-only-fixture-token",
                "connection": self.connection, "clock": lambda: self.now}
        return observe(raw, **(args | overrides))

    def test_exact_three_reads_twice_no_secret(self):
        result = self.inspect()
        self.assertEqual(self.calls,[self.app,self.policy,self.token]*2)
        self.assertEqual(result["bridgeServiceIdentity"],self.pin["client_id"])
        self.assertEqual(result["expiresAtMs"],self.now+15000)
        self.assertNotIn(b"private-read-only-fixture-token",canonical(result))
        self.assertNotIn(uid(3).encode(),canonical(result))
        self.assertNotIn("signature",result)

    def test_wrong_approve_or_host_denied_before_contact(self):
        with self.assertRaises(Denied):
            self.inspect(approved_pins_sha256="0"*64)
        self.pin["application"]["domain"] = "ha-dev.djconnect.dev/v1/watch/moments/machine"
        with self.assertRaises(Denied):
            self.inspect()
        self.assertEqual(self.calls,[])

    def test_denies_alias_disabled_expired_leaked_or_secret_export(self):
        for changes in ({"client_id":"e"*32+".access"},{"enabled":False},{"enabled":None},
                        {"expires_at":"2021-01-01T00:00:00Z"},
                        {"leak_reported_at":"2023-01-01T00:00:00Z"},{"client_secret":"fixture-never-log"}):
            original = self.rows[self.token]
            with self.subTest(changes=changes), self.assertRaises(Denied):
                self.rows[self.token] = original | changes
                self.inspect()
            self.rows[self.token] = original

    def test_policy_change_never_a_lease(self):
        self.rows[self.policy]["include"] = [{"any_valid_service_token":{}}]
        with self.assertRaises(Denied):
            self.inspect()
        self.assertEqual(self.calls,[self.app,self.policy])

    def test_rotation_and_observation_expiry_fail(self):
        self.after = self.rows[self.token] | {"updated_at":"2020-01-02T00:00:00Z"}
        with self.assertRaisesRegex(Denied,"CF_EDGE_PRINCIPAL_SELECTION_CHANGED"):
            self.inspect()
        self.after = None
        values = iter((self.now,self.now+15000))
        with self.assertRaisesRegex(Denied,"CF_EDGE_PRINCIPAL_OBSERVATION_EXPIRED"):
            self.inspect(clock=lambda:next(values))

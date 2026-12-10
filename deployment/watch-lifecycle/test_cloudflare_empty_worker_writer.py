from dataclasses import replace
from email.message import Message
import json
import unittest

import cloudflare_empty_worker_writer as writer
import reserve_private_worker_names as model
from test_reserve_private_worker_names import ProtectedFixture

ACCOUNT = "a" * 32
TEST_VALUE = "example_fixture_credential_only"


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.ports = ProtectedFixture()
        self.ports.setUp()
        self.ports.approved = replace(self.ports.approved, account_sha256=model.digest([
            "DJC-WATCH-RESERVATION-ACCOUNT-V1", ACCOUNT]))
        self.ports.operation = model.digest(["DJC-WATCH-EMPTY-WORKERS-RESERVATION-V1",
                                             self.ports.approved.account_sha256, model.plan_digest()])
        self.requests = []
        self.connections = []
        self.claimed = set()
        self.status = 200
        self.content_type = "application/json"
        self.on_handshake = lambda: None
        self.alter_grant = lambda grant: grant
        self.alter_response = lambda template: model.canonical(template)
        self.throw_after_effect = False
        self.adapter = writer.CloudflareEmptyWorkerWriter(claim=self.claim,
                        now_ms=lambda: self.ports.now, connect=self.connect)
        self.ports.create_metadata_once = self.adapter.create_metadata_once

    def claim(self, *, operation_id, custodian, worker_name):
        self.assertEqual(self.ports.journal[worker_name].state, "attempted_unknown")
        if worker_name in self.claimed:
            return None
        self.claimed.add(worker_name)
        return self.alter_grant(writer.WriteGrant(ACCOUNT, TEST_VALUE, operation_id, worker_name,
            custodian.plan_sha256, custodian.approval_sha256, custodian.writer_principal_sha256,
            custodian.expires_at_ms))

    def connect(self, host, port, *, timeout, context):
        self.assertEqual((host, port, timeout), ("api.cloudflare.com", 443, 5))
        self.assertTrue(context.check_hostname)
        self.assertIsNotNone(context.get_ca_certs())
        self.connections.append(self.Connection(self))
        return self.connections[-1]

    class Connection:
        def __init__(self, parent):
            self.p = parent
            self.headers = Message()
            self.headers["content-type"] = parent.content_type
            self.status = parent.status
            self.closed = False
        def connect(self):
            self.p.on_handshake()
        def request(self, method, path, *, body, headers):
            p = self.p
            p.assertEqual((method, path), ("POST", f"/client/v4/accounts/{ACCOUNT}/workers/workers"))
            p.assertEqual(headers, {"Authorization": "Bearer " + TEST_VALUE, "Accept": "application/json",
                "Content-Type": "application/json", "Accept-Encoding": "identity", "Connection": "close"})
            payload = json.loads(body)
            name = payload["name"]
            p.assertEqual(body, model.canonical(model.body(name)))
            p.assertNotIn(name, p.ports.resources)
            p.requests.append(name)
            if self.status == 200:
                p.ports.resources[name] = p.ports.make_closed(name)
                item = payload | {"id": p.ports.resources[name].worker_id,
                                  "references": dict.fromkeys(model.REF_FIELDS, [])}
                self.raw = p.alter_response({"success": True, "errors": [], "messages": [], "result": item})
        def getresponse(self):
            if self.p.throw_after_effect:
                raise TimeoutError(TEST_VALUE)
            return self
        def read(self, limit):
            self.p.assertEqual(limit, writer.MAX_BODY + 1)
            return self.raw[:limit]
        def close(self):
            self.closed = True

    def stop(self):
        with self.assertRaisesRegex(model.Refused, "^RESERVATION_EFFECT_UNCERTAIN_STOP_STATUS_ONLY$") as caught:
            self.ports.submit()
        self.assertNotIn(TEST_VALUE, str(caught.exception))

    def test_exact_three_then_verified_readbacks_and_no_second_posts(self):
        receipt = self.ports.submit()
        self.assertEqual(tuple(self.requests), model.NAMES)
        self.assertTrue(all(c.closed for c in self.connections))
        self.assertEqual(receipt, self.ports.submit())
        self.assertEqual(tuple(self.requests), model.NAMES)
        self.assertNotIn(ACCOUNT, str(receipt))
        self.assertNotIn(TEST_VALUE, str(receipt))
        self.assertFalse(receipt["activation_allowed"])

    def test_wrong_account_or_approval_never_connects(self):
        self.alter_grant = lambda g: replace(g, account_id="c"*32, approval_sha256="b"*64)
        self.stop()
        self.assertEqual(self.connections, [])

    def test_expired_grant_never_connects(self):
        self.alter_grant = lambda g: replace(g, expires_at_ms=self.ports.now)
        self.stop()
        self.assertEqual(self.connections, [])

    def test_revocation_between_tls_and_post_never_writes(self):
        self.on_handshake = lambda: setattr(self.ports, "approved", None)
        self.stop()
        self.assertEqual(self.requests, [])
        self.assertTrue(self.connections[0].closed)

    def test_http_redirect_conflict_or_retryable_sees_only_one_post(self):
        for status in (301, 307, 409, 429, 503):
            with self.subTest(status=status):
                self.setUp()
                self.status = status
                self.stop()
                self.assertEqual(self.requests, [model.NAMES[0]])
                with self.assertRaisesRegex(model.Refused, "^RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY$"):
                    self.ports.submit()
                self.assertEqual(self.requests, [model.NAMES[0]])

    def test_uncertain_timeout_after_effect_prevents_replay_and_more_posts(self):
        self.throw_after_effect = True
        self.stop()
        self.assertIn(model.NAMES[0], self.ports.resources)
        with self.assertRaisesRegex(model.Refused, "^RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY$"):
            self.ports.submit()
        self.assertEqual(self.requests, [model.NAMES[0]])

    def test_response_malformed_oversized_duplicate_or_exposed_stops(self):
        mutations = [
            lambda e: b"x" * (writer.MAX_BODY + 1),
            lambda e: b'{"success":false,' + model.canonical(e)[1:],
            lambda e: model.canonical(e | {"result": e["result"] | {"subdomain":
                {"enabled": False, "previews_enabled": True}}}),
            lambda e: model.canonical(e | {"result": e["result"] | {"name": model.NAMES[1]}}),
            lambda e: model.canonical(e | {"errors": [{"message": TEST_VALUE}]}),
        ]
        for alter in mutations:
            with self.subTest(alter=alter):
                self.setUp()
                self.alter_response = alter
                self.stop()
                self.assertEqual(self.requests, [model.NAMES[0]])

    def test_exact_request_strips_nothing_rejects_noncanonical_values(self):
        for extra in ({"subdomain": {"enabled": 0, "previews_enabled": False}}, {"routes": []},
                      {"name": "unlisted"}, {"placement": None}):
            with self.subTest(extra=extra):
                name = model.NAMES[0]
                with self.assertRaises(model.Refused):
                    self.adapter.create_metadata_once(operation_id=self.ports.operation,
                        custodian=self.ports.approved, payload=model.body(name) | extra, verify_current=lambda: None)
                self.assertEqual(self.claimed, set())
                self.assertEqual(self.connections, [])

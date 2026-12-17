from unittest import TestCase
from base64 import b64decode

from broker_private_custody_writer import inspect_broker_secret, stage_broker_secret
from consume_watch_machine_production import Denied, decode, digest
import test_private_version_requests as fixture

CLIENT = "b"*32+".access"
SYNTHETIC = b"fixture_only_not_a_credential_"*2
VERSION = "12345678-1234-1234-1234-123456789012"


class BrokerWriterTest(TestCase):
    def setUp(self):
        self.fixture = fixture.VersionRequestTests()
        self.fixture.setUp()
        self.spent = set()
        self.observed = None
        self.sends = self.receives = 0
        self.unknown = False
        self.current = True
        self.client = CLIENT
        self.pin = digest(CLIENT.encode())
        self.secret = bytearray(SYNTHETIC)
        self.capture_authenticated_recipient = self.fixture.broker_witness

    def holds_exact_scope(self, *_):
        return self.current

    def claim_once(self, operation, descriptor, authority, expected):
        if operation in self.spent:
            return False
        self.spent.add(operation)
        self.expected, self.operation = expected, operation
        return True

    def has_prior_attempt(self, operation, *_):
        return operation in self.spent

    def receive(self):
        self.assertEqual(len(self.spent),1)
        self.receives += 1
        return self.client,self.secret

    def create_private_version(self, method, path, body, recheck):
        recheck()
        self.sends += 1
        self.assertEqual(method,"POST")
        worker=self.fixture.pins["scripts"]["watch_broker"]["worker_id"]
        self.assertEqual(path,f'/client/v4/accounts/{self.fixture.pins["account_id"]}/workers/workers/{worker}/versions?deploy=false')
        content=decode(body)
        self.assertEqual(content["annotations"],{"workers/tag":"broker-custody-"+self.operation})
        self.assertEqual(content["bindings"],[{"type":"secret_text","name":"WATCH_MACHINE_BROKER_ACCESS_CLIENT_SECRET","text":SYNTHETIC.decode()}])
        self.assertEqual(content["main_module"],"watch-machine-broker.mjs")
        self.observed=dict(version_id=VERSION,operation_id=self.operation,
            module_sha256=digest(b64decode(content["modules"][0]["content_base64"])),
            binding_name=content["bindings"][0]["name"],binding_type="secret_text",
            active_pointer_sha256=self.expected.active_pointer_sha256,public_route_present=False,
            preview_urls_present=False,default_provider_egress=False)
        if self.unknown:
            raise TimeoutError("fixture response lost")
        return VERSION

    def read_private_version(self, descriptor, operation):
        self.assertEqual(descriptor.role,"watch_broker")
        self.assertEqual(operation,self.operation)
        return self.observed

    def run_entry(self, entry=stage_broker_secret, *, mounted=True):
        def dispatch(request, pins, *, authority, expected, now_ms):
            extra={"receive_once":self.receive} if entry is stage_broker_secret else {}
            return entry(request,pins,authority=authority,expected=expected,now_ms=lambda:now_ms,
                         ports=self if mounted else None,approved_client_id_sha256=self.pin,**extra)
        return self.fixture.inspect(planner_fn=dispatch)

    def test_exact_single_inactive_version_and_redacted_readback(self):
        value=self.run_entry()
        self.assertEqual(value.version_id,VERSION)
        self.assertFalse(value.activation_allowed)
        self.assertNotIn(SYNTHETIC.decode(),repr(value))
        self.assertEqual(set(self.secret),{0})
        self.assertEqual(self.run_entry(inspect_broker_secret),value)
        with self.assertRaisesRegex(Denied,"PRIOR_ATTEMPT_STATUS_ONLY"):
            self.run_entry()
        self.assertEqual((self.receives,self.sends),(1,1))

    def test_lost_response_status_only_no_reissue(self):
        self.unknown=True
        with self.assertRaisesRegex(Denied,"EFFECT_OUTCOME_STATUS_ONLY"):
            self.run_entry()
        self.assertEqual(self.run_entry(inspect_broker_secret).version_id,VERSION)
        self.observed["preview_urls_present"]=True
        with self.assertRaisesRegex(Denied,"EFFECT_OUTCOME_STATUS_ONLY"):
            self.run_entry(inspect_broker_secret)
        with self.assertRaisesRegex(Denied,"PRIOR_ATTEMPT_STATUS_ONLY"):
            self.run_entry()
        self.assertEqual((self.receives,self.sends),(1,1))
        self.assertEqual(set(self.secret),{0})

    def test_no_ports_bad_pin_or_unapproved_secret_deny(self):
        with self.assertRaisesRegex(Denied,"WRITER_UNAVAILABLE"):
            self.run_entry(mounted=False)
        self.pin=digest(b"wrong")
        with self.assertRaisesRegex(Denied,"WITNESS_INVALID"):
            self.run_entry()
        self.assertEqual((self.receives,self.sends),(0,0))
        self.pin=digest(CLIENT.encode())
        self.client="c"*32+".access"
        with self.assertRaisesRegex(Denied,"EFFECT_OUTCOME_STATUS_ONLY"):
            self.run_entry()
        self.assertEqual((self.receives,self.sends),(1,0))
        self.assertEqual(set(self.secret),{0})

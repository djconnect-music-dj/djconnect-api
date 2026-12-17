from base64 import b64decode
from dataclasses import replace
from unittest import TestCase

import private_version_requests as planner
from consume_watch_machine_production import Denied, canonical, decode, digest
from read_private_stage_content import PRIVATE_MODULES
import test_read_private_stage_custody as custody_fixture
import test_stage_watch_machine_private as stage_fixture


class VersionRequestTests(TestCase):
    def setUp(self):
        custody = custody_fixture.ReadCustodyFixture()
        custody.setUp()
        stage = stage_fixture.StageFixture()
        stage.setUp()
        for role, name in (("watch_authority","djc-watch-machine-authority"),("watch_broker","djc-watch-machine-broker")):
            custody.plan["scripts"][role]["script"] = name
        self.pins = custody.plan
        self.request = stage.request
        self.now = stage.now
        self.state = stage.old
        self.authority = stage.authority

    def inspect(self, *, change=None, adjust_state=None, request=None, now=None, planner_fn=planner.plan):
        pins = self.pins
        if change is not None:
            change(pins)
        pins_bytes = canonical(pins)
        rollback = digest(canonical(["DJC-WATCH-PRIVATE-ROLLBACK-POINTER-V1",pins["account_id"],pins["scripts"]]))
        inventory = decode(self.request.inventory)
        inventory["rollback_digest"] = rollback
        inventory_data = canonical(inventory)
        metadata = decode(self.request.cloudflare_metadata)
        metadata["inventory_sha256"] = digest(inventory_data)
        metadata_data = canonical(metadata)
        new_request = replace(self.request, inventory=inventory_data, cloudflare_metadata=metadata_data)
        inputs = replace(self.authority.inputs, inventory_sha256=digest(inventory_data), metadata_sha256=digest(metadata_data), rollback_digest=rollback)
        authority = replace(self.authority, inputs=inputs,resource_scope_sha256=digest(pins_bytes))
        state = replace(self.state, resource_scope_sha256=authority.resource_scope_sha256,active_pointer_sha256=rollback)
        if adjust_state:
            state = adjust_state(state)
        return planner_fn(request or new_request,pins_bytes,authority=authority,expected=state,now_ms=self.now if now is None else now)

    def test_exact_two_version_plans_never_pin_api_or_edge_or_activation(self):
        items = self.inspect()
        self.assertEqual(tuple(p.role for p in items),tuple(PRIVATE_MODULES))
        for p in items:
            self.assertEqual(p.method,"POST")
            self.assertTrue(p.path.endswith("/"+self.pins["scripts"][p.role]["worker_id"]+"/versions?deploy=false"))
            self.assertFalse(p.activation_allowed)
            self.assertEqual(digest(p.payload),p.payload_sha256)
            content = decode(p.payload)
            self.assertEqual(set(content),{"bindings","compatibility_date","compatibility_flags","main_module","modules"})
            self.assertEqual(content["bindings"],[])
            self.assertEqual(content["main_module"],PRIVATE_MODULES[p.role])
            self.assertEqual(digest(b64decode(content["modules"][0]["content_base64"])),p.module_sha256)
            self.assertNotIn("synthetic immutable module",repr(p))

    def test_rejects_live_route_existing_candidate_wrong_roles_and_expired_scope(self):
        with self.assertRaises(Denied):
            self.inspect(adjust_state=lambda x:replace(x,public_route_present=True))
        with self.assertRaises(Denied):
            self.inspect(adjust_state=lambda x:replace(x,candidate_sha256="12"*32,private_version_set_sha256="13"*32))
        with self.assertRaises(Denied):
            self.inspect(now=self.authority.valid_until_ms)
        with self.assertRaises(Denied):
            self.inspect(change=lambda p:p["scripts"]["watch_broker"].__setitem__("script","some-other-worker"))

    def test_refuses_alias_to_public_worker_and_combined_custody_identity(self):
        def alias(pins):
            pins["scripts"]["watch_broker"]["worker_id"] = pins["scripts"]["api"]["worker_id"]
        with self.assertRaisesRegex(Denied,"SCRIPT_ALIAS"):
            self.inspect(change=alias)
        self.authority = replace(self.authority,
            independent_effect_identity_sha256=self.authority.independent_reader_identity_sha256)
        with self.assertRaisesRegex(Denied,"AUTHORITY_UNAVAILABLE"):
            self.inspect()

    def test_rejects_modified_artifact(self):
        with self.assertRaises(Denied):
            self.inspect(request=replace(self.request,package=self.request.package+b"modified"))

    def broker_witness(self, authority, expected, module_sha):
        client = "b"*32 + ".access"
        return dict(kind="watch_machine_broker_recipient_scope_v1",account_id=self.pins["account_id"],
            worker_id=self.pins["scripts"]["watch_broker"]["worker_id"],source_sha=authority.inputs.source,
            module_sha256=module_sha,rollback_sha256=expected.active_pointer_sha256,client_id=client,
            client_id_sha256=digest(client.encode()),transport="direct_private_version_only",
            activation_allowed=False,not_after_ms=self.now+1)

    def test_broker_custody_preflight_never_plans_a_deploy_or_carries_secret(self):
        def scoped(*args, **kwargs):
            return planner.plan_broker_custody(*args, **kwargs,approved_client_id_sha256=digest(("b"*32+".access").encode()),
                capture_authenticated_recipient=self.broker_witness)
        value=self.inspect(planner_fn=scoped)
        self.assertEqual(value.role,"watch_broker")
        self.assertEqual(value.method,"POST")
        self.assertTrue(value.path.endswith("/"+self.pins["scripts"]["watch_broker"]["worker_id"]+"/versions?deploy=false"))
        self.assertNotIn("/secrets",value.path)
        self.assertEqual((value.binding_name,value.binding_type),("WATCH_MACHINE_BROKER_ACCESS_CLIENT_SECRET","secret_text"))
        self.assertEqual(value.approved_client_id_sha256,digest(("b"*32+".access").encode()))
        self.assertFalse(value.activation_allowed)
        self.assertNotIn(".access",repr(value))
        self.assertFalse(hasattr(value,"payload"))

    def test_broker_custody_fail_closed_without_port_bad_pin_or_secret_input(self):
        with self.assertRaisesRegex(Denied,"CUSTODY_ADAPTER_UNAVAILABLE"):
            self.inspect(planner_fn=planner.plan_broker_custody)
        for mutation in ({"worker_id":self.pins["scripts"]["watch_authority"]["worker_id"]},
                         {"client_id":"c"*32+".access","client_id_sha256":digest(("c"*32+".access").encode())}, {"not_after_ms":self.now},
                         {"transport":"dashboard_deploy"}, {"activation_allowed":True},
                         {"secret":"synthetic-must-never-be-accepted"}):
            with self.subTest(fields=tuple(mutation)),self.assertRaisesRegex(Denied,"CUSTODY_WITNESS_INVALID"):
                def scoped(*args,**kwargs):
                    return planner.plan_broker_custody(*args,**kwargs,approved_client_id_sha256=digest(("b"*32+".access").encode()),
                        capture_authenticated_recipient=
                        lambda *coordinates:self.broker_witness(*coordinates)|mutation)
                self.inspect(planner_fn=scoped)

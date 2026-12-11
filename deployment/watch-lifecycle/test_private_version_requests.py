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

    def inspect(self, *, change=None, adjust_state=None, request=None, now=None):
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
        return planner.plan(request or new_request,pins_bytes,authority=authority,expected=state,now_ms=self.now if now is None else now)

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

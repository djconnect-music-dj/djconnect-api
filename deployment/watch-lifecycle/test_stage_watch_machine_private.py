from dataclasses import replace
from io import BytesIO
from unittest import TestCase
from zipfile import ZipFile

import stage_watch_machine_private as subject
import test_consume_watch_machine_production as entry_fixture
from consume_watch_machine_production import Denied,canonical,decode,digest


class StageFixture(TestCase):
    def setUp(self):
        fixture = entry_fixture.OfflineWorkflowFixture()
        fixture.setUp()
        prior = fixture.inventory()
        with ZipFile(BytesIO(fixture.responses[f"/repos/{entry_fixture.subject.RELAY}/actions/artifacts/30/zip"])) as archive:
            artifact = archive.read(entry_fixture.subject.ARTIFACT_MEMBER)
        inventory = canonical(prior)+b"\n"
        meta={"schema_version":1,"kind":"watch_machine_exact_cloudflare_metadata_v1","environment":subject.ENVIRONMENT,
              "inventory_sha256":digest(inventory),"metadata_plan_sha256":prior["custody_metadata_digest"],
              "checks":["exact_access_application","exact_machine_policy","exact_d1_identity","exact_worker_versions",
                        "exact_service_and_owner_bindings"],
              "route_activation_verified":False,"service_credential_custody_verified":False,
              "provider_effect_adapter_available":False,"activation_allowed":False}
        self.request=subject.Request(inventory,canonical(meta)+b"\n",artifact)
        self.now=fixture.now
        inp=subject.parse(self.request,self.now)
        self.authority=subject.Authority(inp,"ab"*32,"bc"*32,"cd"*32,subject.READ_SCOPE,subject.EFFECT_SCOPE,self.now+500)
        self.old=subject.PrivateState(self.authority.resource_scope_sha256,inp.rollback_digest,"de"*32,None,None,False,False,False)
        self.state=self.old
        self.reserved=set()
        self.burned=set()
        self.trace=[]
        self.behavior=None

    def verify_current(self, inputs):
        self.trace.append("auth")
        return self.authority if self.authority is not None and inputs == self.authority.inputs else None

    def reserve_once(self, operation_id, authority):
        self.trace.append("reserve")
        if operation_id in self.reserved:
            return False
        self.reserved.add(operation_id)
        if self.behavior == "move_active":
            self.state=replace(self.state,active_pointer_sha256="12"*32)
        if self.behavior == "revoke":
            self.authority=None
        return True

    def begin_effect_once(self, operation_id, authority):
        self.trace.append("burn")
        if operation_id not in self.reserved or operation_id in self.burned:
            return False
        self.burned.add(operation_id)
        if self.behavior == "lost_burn_reply":
            raise TimeoutError("fixture lost durable burn reply")
        if self.behavior == "revoke_during_burn":
            self.authority = None
        if self.behavior == "move_during_burn":
            self.state = replace(self.state,version_pointer_sha256="ba"*32)
        return True

    def read_private(self, authority):
        self.trace.append("read")
        return self.state

    def publish_private_versions(self, *, operation_id, authority, expected, package, verify_current):
        verify_current()
        self.assertIn(operation_id,self.reserved)
        self.assertIn(operation_id,self.burned)
        self.assertEqual(self.state,expected)
        self.assertEqual(package,self.request.package)
        self.trace.append("private_effect")
        if self.behavior == "ambiguous":
            raise RuntimeError("unapproved raw provider detail")
        self.state=replace(self.state,version_pointer_sha256="ef"*32,
                           candidate_sha256=authority.inputs.artifact_sha256,private_version_set_sha256="12"*32)
        if self.behavior == "public_after":
            self.state=replace(self.state,public_route_present=True)

    def confirm_once(self,operation,state,authority):
        self.trace.append("confirmed")
        self.assertEqual(self.state,state)
        self.assertIn(operation,self.reserved)

    def stage(self, request=None):
        return subject.stage_private(self.request if request is None else request,ports=self,now_ms=lambda:self.now)

    def test_exact_private_set_once_and_replay_readback_without_effect_or_activation(self):
        got=self.stage()
        self.assertEqual(got.state,"staged_private")
        self.assertEqual(self.state.active_pointer_sha256,self.old.active_pointer_sha256)
        self.assertFalse(got.activation_allowed)
        trace=[x for x in self.trace if x != "auth"]
        self.assertEqual(trace,["read","reserve","read","burn","read","private_effect","read","confirmed"])
        self.trace.clear()
        replay=self.stage()
        self.assertEqual(replay.state,"already_private")
        self.assertEqual(got.operation_id,replay.operation_id)
        self.assertEqual([x for x in self.trace if x != "auth"],["read"])

    def test_modified_input_or_wrong_receipt_cannot_reach_an_effect(self):
        for changed in (
            replace(self.request,package=self.request.package+b"extra"),
            replace(self.request,cloudflare_metadata=canonical(decode(self.request.cloudflare_metadata) | {"inventory_sha256":"0"*64})),
            replace(self.request,inventory=canonical(decode(self.request.inventory) | {"unknown":"field"})),
        ):
            with self.assertRaises(Denied):
                self.stage(changed)
        self.assertNotIn("private_effect",self.trace)
        self.assertEqual(self.reserved,set())

    def test_missing_unauthenticated_or_excessive_scope_refuses_before_read(self):
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_PROTECTED_PORTS_UNAVAILABLE"):
            subject.stage_private(self.request,ports=None,now_ms=lambda:self.now)
        original=self.authority
        for bad in (None,replace(original,effect_permissions=("deploy","route")),
                    replace(original,independent_reader_identity_sha256=original.independent_effect_identity_sha256),
                    replace(original,reader_permissions=("broad_read",))):
            self.authority=bad
            with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_INDEPENDENT_AUTHORITIES_UNAVAILABLE"):
                self.stage()
        self.assertNotIn("read",self.trace)

    def test_lost_lease_or_changed_active_pointer_before_private_write_stops(self):
        original=self.authority
        for behavior in ("move_active","revoke","revoke_during_burn","move_during_burn"):
            self.behavior=behavior
            self.state=self.old
            self.trace.clear()
            self.reserved.clear()
            self.burned.clear()
            self.authority=original
            with self.assertRaises(Denied):
                self.stage()
            self.assertNotIn("private_effect",self.trace)

    def test_lost_durable_effect_burn_reply_cannot_reach_transport_or_retry(self):
        self.behavior = "lost_burn_reply"
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_PRIOR_ATTEMPT_STATUS_ONLY"):
            self.stage()
        self.behavior = None
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_PRIOR_ATTEMPT_STATUS_ONLY"):
            self.stage()
        self.assertEqual(self.trace.count("burn"), 1)
        self.assertNotIn("private_effect", self.trace)
        self.assertEqual(len(self.burned), 1)

    def test_uncertain_write_stays_status_only_without_retry(self):
        self.behavior="ambiguous"
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_EFFECT_OUTCOME_UNCERTAIN"):
            self.stage()
        self.assertNotIn("confirmed",self.trace)
        self.behavior=None
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_PRIOR_ATTEMPT_STATUS_ONLY"):
            self.stage()
        self.assertEqual(self.trace.count("private_effect"),1)

    def test_post_read_detects_public_boundary_drift_without_returning_a_receipt(self):
        self.behavior="public_after"
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_EFFECT_OUTCOME_UNCERTAIN"):
            self.stage()
        self.assertNotIn("confirmed",self.trace)

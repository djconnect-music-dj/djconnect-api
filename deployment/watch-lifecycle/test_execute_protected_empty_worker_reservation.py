from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import execute_protected_empty_worker_reservation as subject
import protected_reservation_custody as custody
import reserve_private_worker_names as model
import test_cloudflare_empty_worker_writer as http_fixture
import test_protected_reservation_custody as custody_fixture
import test_verify_empty_worker_reservation as review_fixture
import verify_empty_worker_reservation as review
from consume_watch_machine_production import Denied, canonical, digest
from test_consume_watch_machine_production import zip_bytes


class ProtectedExecutionTests(unittest.TestCase):
    def setUp(self):
        self.http = http_fixture.TransactionTests()
        self.http.setUp()
        self.review = review_fixture.HostedReservationReviewFixture()
        self.review.setUp()
        r = self.review
        account = http_fixture.ACCOUNT
        r.pins["account_id"] = account
        r.raw = canonical(r.pins)
        intent_path = f"/repos/{review.CORE}/contents/{review.INTENT}?ref={r.core_sha}"
        intent = r.gh_rows[intent_path]
        intent["read_pins_sha256"] = digest(r.raw)
        intent["account_sha256"] = self.http.ports.approved.account_sha256
        approval = intent["approval"]
        approval["transcript_sha256"] = digest(canonical({k:v for k,v in intent.items() if k != "approval"} |
            {"approval_scope":approval["scope"],"approval_expires_at_ms":approval["expires_at_ms"]}))
        r.intent_digest = digest(canonical(intent))
        for name in model.NAMES:
            r.cf_rows[name] = review_fixture.Reply(404, {})
        output = zip_bytes(review.RECEIPT, canonical(r.dry()) + b"\n")
        receipt_digest = digest(output)
        artifact_path = f"/repos/{review.RELAY}/actions/artifacts/21"
        r.gh_rows[artifact_path] = {"id":21,"name":"watch-empty-worker-dry-run-10-2","expired":False,
            "digest":"sha256:"+receipt_digest,"size_in_bytes":len(output),"workflow_run":{
            "id":10,"head_sha":r.workflow_sha,"head_repository_id":review.RELAY_ID}}
        r.gh_rows[artifact_path+"/zip"] = output
        self.blob_path = f"/repos/{review.RELAY}/contents/{review.WORKFLOW}?ref={r.workflow_sha}"
        r.gh_rows[self.blob_path] = {"sha":"c"*40}
        self.coordinates = dict(core_sha=r.core_sha,intent_digest=r.intent_digest,workflow_sha=r.workflow_sha,
                               prior_run="10",prior_attempt="2",receipt_id="21",receipt_digest=receipt_digest)
        self.external = custody_fixture.ExternalFixture()
        pins = custody.Pins(r.workflow_sha,"c"*40,r.core_sha,r.intent_digest,receipt_digest,intent["account_sha256"],
                            "4"*64,self.external.epoch,"7"*64)
        self.approval = custody.Approval(pins,custody.REPOSITORY_ID,custody.WORKFLOW,custody.ENVIRONMENT,
             True,True,31,1,r.now-10,r.now+4000,model.plan_digest())
        self.route = custody.RouteProof(pins.account_sha256,pins.route_policy_sha256,model.NAMES,
                                       True,True,r.now-10,r.now+4000)
        self.http.ports.approved = replace(self.http.ports.approved,
            approval_sha256=custody.approval_digest(self.approval),expires_at_ms=self.approval.expires_at_ms)
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        epoch = Path(root.name)/"epoch"
        epoch.write_bytes(self.external.epoch.encode())
        epoch.chmod(0o600)
        runner = custody.Journal(root.name,pins=pins,authority=lambda:self.approval,
            route_read=lambda:self.route,external=self.external,now_ms=lambda:r.now)
        self.addCleanup(runner.close)
        self.effects = subject.ProtectedEffects(runner,self.http.ports,self.claim)

    def claim(self, *, operation_id, custodian, worker_name):
        self.assertIn(self.effects.runner._slot(operation_id,worker_name),self.effects.runner.sent)
        # Actual runner handles the spend; fixture broker only dispatches the grant.
        self.http.ports.journal[worker_name]=model.Journal("attempted_unknown")
        return self.http.claim(operation_id=operation_id,custodian=custodian,worker_name=worker_name)

    def submit(self, **kw):
        return subject.execute_protected_create(self.review.gh, **(dict(effects=self.effects,
            now_ms=lambda:self.review.now,connect=self.http.connect) | self.coordinates | kw))

    def test_exact_intent_to_three_posts_then_reads_and_no_duplicate(self):
        receipt=self.submit()
        self.assertEqual(self.http.requests,list(model.NAMES))
        self.assertEqual(len(self.external.records),3)
        self.assertFalse(receipt["activation_allowed"])
        self.assertEqual(receipt,self.submit())
        self.assertEqual(self.http.requests,list(model.NAMES))

    def test_missing_production_effect_dependencies_no_post(self):
        with self.assertRaisesRegex(Denied,"RESERVATION_PROTECTED_WRITE_ADAPTER_UNAVAILABLE"):
            self.submit(effects=None)
        self.assertEqual(self.external.records,{})
        self.assertEqual(self.http.connections,[])

    def test_changed_blob_receipt_or_closure_stops_before_claim(self):
        for kind in ("blob","receipt","closure"):
            with self.subTest(kind=kind):
                if kind=="blob":
                    self.review.gh_rows[self.blob_path]={"sha":"d"*40}
                    with self.assertRaises(model.Refused):
                        self.submit()
                    self.review.gh_rows[self.blob_path]={"sha":"c"*40}
                elif kind=="receipt":
                    with self.assertRaises(Denied):
                        self.submit(receipt_digest="f"*64)
                else:
                    self.route=replace(self.route,exclusive_route_owner_current=False)
                    with self.assertRaises(model.Refused):
                        self.submit()
                self.assertEqual(self.external.records,{})
                self.assertEqual(self.http.connections,[])

    def test_later_unknown_spend_stops_first_post_even_if_receipt_store_unseen(self):
        self.effects.runner.mark_attempt_once(self.http.ports.operation,model.NAMES[-1])
        with self.assertRaisesRegex(model.Refused,"RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY"):
            self.submit()
        self.assertEqual(len(self.external.records),1)
        self.assertEqual(self.http.connections,[])

    def test_real_writer_lost_response_is_not_replayed(self):
        self.http.throw_after_effect=True
        with self.assertRaisesRegex(model.Refused,"RESERVATION_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
            self.submit()
        with self.assertRaisesRegex(model.Refused,"RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY"):
            self.submit()
        self.assertEqual(len(self.external.records),1)
        self.assertEqual(self.http.requests,[model.NAMES[0]])

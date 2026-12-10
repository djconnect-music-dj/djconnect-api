from dataclasses import replace
import unittest

import reserve_private_worker_names as subject


class ProtectedFixture(unittest.TestCase):
    def setUp(self):
        self.now=200_000
        self.approved=subject.Custodian("1"*64,subject.plan_digest(),"2"*64,"3"*64,"4"*64,
              subject.READ,subject.PROVIDER_WRITE,subject.EFFECT_SCOPE,True,self.now+9_000)
        self.operation=subject.digest(["DJC-WATCH-EMPTY-WORKERS-RESERVATION-V1",
                                      self.approved.account_sha256,subject.plan_digest()])
        self.resources={}
        self.journal={}
        self.trace=[]
        self.behavior=None

    def authorize(self,supplied):
        return self.approved if self.approved and supplied == self.approved.plan_sha256 else None

    def inspect_name(self,custodian,name):
        self.trace.append(("read",name))
        return self.resources.get(name,subject.Observation(custodian.account_sha256,name,"confirmed_absent"))

    def inspect_id(self,custodian,worker_id):
        self.trace.append(("id",worker_id))
        return next(v for v in self.resources.values() if v.worker_id == worker_id)

    def journal_read(self,operation,name):
        self.assertEqual(operation,self.operation)
        return self.journal.get(name,subject.Journal("unseen"))

    def mark_attempt_once(self,operation,name,custodian):
        self.assertEqual(operation,self.operation)
        if name in self.journal:
            return False
        self.trace.append(("mark",name))
        self.journal[name]=subject.Journal("attempted_unknown")
        if self.behavior == "revoke":
            self.approved=None
        return True

    def make_closed(self,name):
        return subject.Observation(self.approved.account_sha256,name,"present",
                    f"{subject.NAMES.index(name)+11:032x}",None,False,False,True,True)

    def create_metadata_once(self,*,operation_id,custodian,payload,verify_current):
        verify_current()
        self.assertEqual(operation_id,self.operation)
        name=payload["name"]
        self.assertEqual(payload,subject.body(name))
        self.assertEqual(self.journal[name].state,"attempted_unknown")
        self.trace.append(("create",name))
        self.assertNotIn(name,self.resources)
        self.resources[name]=self.make_closed(name)
        if self.behavior == "lost_response":
            raise RuntimeError("sensitive provider detail must not be echoed")
        if self.behavior == "public":
            self.resources[name]=replace(self.resources[name],previews_enabled=True)
        return self.resources[name].worker_id

    def confirm_once(self,permanent_receipt,custodian):
        self.journal[permanent_receipt.name]=subject.Journal("confirmed",permanent_receipt)

    def submit(self):
        return subject.reserve_exact_three(ports=self,now_ms=lambda:self.now)

    def test_deterministic_credentials_free_plan_and_complete_idempotent_reservation(self):
        a,b=subject.dry_plan(),subject.dry_plan()
        self.assertEqual(subject.digest(a),subject.digest(b))
        self.assertIn("{approved_account_id}",a["endpoint"])
        self.assertFalse(a["execution_authorized"])
        result=self.submit()
        creates=[name for kind,name in self.trace if kind=="create"]
        self.assertEqual(tuple(creates),subject.NAMES)
        first_effect=next(i for i,row in enumerate(self.trace) if row[0]=="create")
        self.assertIn(("read",subject.NAMES[-1]),self.trace[:first_effect])
        self.assertEqual(len(result["workers"]),3)
        self.assertFalse(result["activation_allowed"])
        serialized=subject.canonical(result)
        for v in self.resources.values():
            self.assertNotIn(v.worker_id.encode(),serialized)
        self.trace.clear()
        self.assertEqual(result,self.submit())
        self.assertNotIn("create",[kind for kind,_ in self.trace])

    def test_prior_exact_verified_receipt_only_then_two_new_metadata_names(self):
        name=subject.NAMES[1]
        earlier=self.make_closed(name)
        self.resources[name]=earlier
        self.journal[name]=subject.Journal("confirmed",subject.Prior(self.operation,
                            self.approved.account_sha256,name,earlier.worker_id))
        self.submit()
        self.assertEqual([x for k,x in self.trace if k=="create"],[subject.NAMES[0],subject.NAMES[2]])

    def test_any_unowned_existing_or_missing_auth_blocks_all_three_before_effect(self):
        name=subject.NAMES[-1]
        self.resources[name]=self.make_closed(name)
        with self.assertRaisesRegex(subject.Refused,"RESERVATION_WORKER_NOT_CONFIRMED_ABSENT"):
            self.submit()
        self.assertNotIn("create",[kind for kind,_ in self.trace])
        self.trace.clear()
        self.approved=replace(self.approved,writer_provider_permissions=("Workers Admin",))
        with self.assertRaisesRegex(subject.Refused,"RESERVATION_EXACT_AUTHORITY_UNAVAILABLE"):
            self.submit()
        self.assertEqual(self.trace,[])

    def test_lost_response_or_bad_public_flags_leave_unknown_no_retry_no_next_names(self):
        for behavior in ("lost_response","public"):
            self.behavior=behavior
            self.trace.clear()
            self.journal.clear()
            self.resources.clear()
            with self.assertRaisesRegex(subject.Refused,"RESERVATION_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
                self.submit()
            self.assertEqual([x for k,x in self.trace if k=="create"],[subject.NAMES[0]])
            self.assertEqual(self.journal[subject.NAMES[0]].state,"attempted_unknown")
            self.behavior=None
            with self.assertRaisesRegex(subject.Refused,"RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY"):
                self.submit()
            self.assertEqual(len([x for k,x in self.trace if k=="create"]),1)

    def test_scope_revocation_during_attempt_consumes_no_provider_operation(self):
        self.behavior="revoke"
        with self.assertRaisesRegex(subject.Refused,"RESERVATION_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
            self.submit()
        self.assertEqual(self.journal[subject.NAMES[0]].state,"attempted_unknown")
        self.assertNotIn("create",[kind for kind,_ in self.trace])

    def test_real_metadata_projection_refuses_untrusted_404_and_missing_inline_closure(self):
        params=dict(account_sha256=self.approved.account_sha256,exact_name=subject.NAMES[0])
        with self.assertRaisesRegex(subject.Refused,"RESERVATION_WORKER_NOT_CONFIRMED_ABSENT"):
            subject.project_provider_observation(**params,status=404,result=None)
        result={"id":"9"*32,"name":subject.NAMES[0],"deployed_on":None,
                "subdomain":{"enabled":False,"previews_enabled":False},
                "references":{key:[] for key in subject.REF_FIELDS}}
        projected=subject.project_provider_observation(**params,status=200,result=result)
        with self.assertRaisesRegex(subject.Refused,"RESERVATION_WORKER_NOT_VERIFIED_EMPTY"):
            subject.closed(projected,exact_name=params["exact_name"],account=params["account_sha256"])
        projected=subject.project_provider_observation(**params,status=200,result=result,independent_route_closure=True)
        subject.closed(projected,exact_name=params["exact_name"],account=params["account_sha256"])

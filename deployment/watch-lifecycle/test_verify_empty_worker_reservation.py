from dataclasses import dataclass
import unittest

import verify_empty_worker_reservation as subject
from consume_watch_machine_production import Denied,canonical,digest
from test_consume_watch_machine_production import zip_bytes


@dataclass
class Reply:
    status: int
    payload: dict
    read_calls: int = 0

    def getheader(self,k,d):
        return "application/json" if k == "Content-Type" else d

    def read(self,limit):
        self.read_calls+=1
        return canonical(self.payload)[:limit]


class HostedReservationReviewFixture(unittest.TestCase):
    def setUp(self):
        relay,core=subject.RELAY,subject.CORE
        self.now=200_000
        self.workflow_sha,self.core_sha="a"*40,"b"*40
        self.pins={"schema_version":1,"kind":"watch_empty_worker_read_pins_v1","account_id":"1"*32,
                   "anchor_worker_id":"2"*32,"anchor_worker_name":"fixture-existing-relay"}
        self.raw=canonical(self.pins)
        intent={"schema_version":1,"kind":"watch_empty_worker_metadata_reservation_v1","environment":subject.ENVIRONMENT,
                "workflow_sha":self.workflow_sha,"plan_sha256":subject.plan_digest(),
                "account_sha256":digest(canonical(["DJC-WATCH-RESERVATION-ACCOUNT-V1",self.pins["account_id"]])),
                "read_pins_sha256":digest(self.raw)}
        scope="EXACT_EMPTY_WORKER_METADATA_REVIEW"
        expires=self.now+5_000
        intent["approval"]={"state":"APPROVED","scope":scope,"expires_at_ms":expires,
                            "transcript_sha256":digest(canonical(intent | {"approval_scope":scope,"approval_expires_at_ms":expires}))}
        self.intent_digest=digest(canonical(intent))
        self.gh_rows={
          "/repositories/"+str(subject.RELAY_ID):{"id":subject.RELAY_ID,"full_name":relay},
          "/repositories/"+str(subject.CORE_ID):{"id":subject.CORE_ID,"full_name":core},
          f"/repos/{relay}/branches/main":{"protected":True,"commit":{"sha":self.workflow_sha}},
          f"/repos/{core}/branches/main":{"protected":True,"commit":{"sha":self.core_sha}},
          f"/repos/{core}/contents/{subject.INTENT}?ref={self.core_sha}":intent,
          f"/repos/{relay}/actions/runs/10/attempts/2":{"id":10,"run_attempt":2,"path":subject.WORKFLOW,
               "head_branch":"main","head_sha":self.workflow_sha,"event":"workflow_dispatch","status":"completed",
               "conclusion":"success","head_repository":{"id":subject.RELAY_ID},"workflow_id":27},
          f"/repos/{relay}/actions/workflows/watch-machine-empty-worker-reservation.yml":{"id":27},
        }
        def response(result):
            return Reply(200,{"success":True,"errors":[],"result":result})
        self.cf_rows={self.pins["anchor_worker_id"]:response({"id":self.pins["anchor_worker_id"],"name":self.pins["anchor_worker_name"]}),
                      subject.NAMES[0]:Reply(404,{"private":"not read"}),
                      subject.NAMES[1]:response({"id":"c"*32,"name":subject.NAMES[1],"deployed_on":None,
                                                 "subdomain":{"enabled":False,"previews_enabled":False},
                                                 "references":{key:[] for key in subject.REF_FIELDS},
                                                 "ignored_provider_data":"should never be emitted"}),
                      subject.NAMES[2]:response({"id":"d"*32,"name":subject.NAMES[2],"deployed_on":"present"})}
        self.requests=[]

    def gh(self,route,**kwargs):
        answer=self.gh_rows[route]
        return answer if type(answer) is bytes else canonical(answer)

    def cf(self,host,timeout):
        fixture=self
        class MockConnection:
            def request(self,method,path,headers):
                fixture.assertEqual(host,"api.cloudflare.com")
                fixture.assertEqual(timeout,10)
                fixture.assertEqual(method,"GET")
                fixture.assertEqual(headers["Authorization"],"Bearer mock-read-only-metadata-secret")
                prefix="/client/v4/accounts/"+fixture.pins["account_id"]+"/workers/workers/"
                fixture.assertTrue(path.startswith(prefix))
                self.key=path.removeprefix(prefix)
                fixture.assertIn(self.key,fixture.cf_rows)
                fixture.requests.append(self.key)

            def getresponse(self):
                return fixture.cf_rows[self.key]

            def close(self):
                pass
        return MockConnection()

    def dry(self,**changes):
        args=dict(core_sha=self.core_sha,intent_digest=self.intent_digest,workflow_sha=self.workflow_sha,
                  own_run="10",own_attempt="2",read_pins_raw=self.raw,
                  read_token="mock-read-only-metadata-secret",now_fn=lambda:self.now,connection=self.cf)
        return subject.dry_review(self.gh,**(args | changes))

    def test_dry_runs_are_exact_names_and_conservative_no_data_or_secret_output(self):
        row=self.dry()
        self.assertEqual(self.requests,[self.pins["anchor_worker_id"],*subject.NAMES])
        self.assertEqual(self.cf_rows[subject.NAMES[0]].read_calls,0)
        self.assertEqual([x["state"] for x in row["metadata_observations"]],
            ["not_found_requires_independent_absence","empty_metadata_requires_independent_closure_and_prior_receipt",
             "existing_not_verified_empty"])
        self.assertFalse(row["closure_attested"] or row["activation_allowed"] or row["execution_authorized"])
        for sensitive in (self.pins["account_id"],self.pins["anchor_worker_id"],"ignored_provider_data","mock-read-only-metadata-secret"):
            self.assertNotIn(sensitive.encode(),canonical(row))

    def test_wrong_pins_unapproved_or_metadata_secret_missing_never_reaches_cloudflare(self):
        for changed in ({"read_pins_raw":b"{}"},{"core_sha":"0"*40},{"intent_digest":"0"*64},{"read_token":""}):
            with self.assertRaises(Denied):
                self.dry(**changed)
        self.assertEqual(self.requests,[])

    def test_auth_failure_and_redirect_are_never_not_found_or_retried(self):
        for status in (302,403):
            self.requests.clear()
            row=Reply(status,{"secret":"never read"})
            self.cf_rows[subject.NAMES[0]]=row
            with self.assertRaisesRegex(Denied,"RESERVATION_METADATA_READ_UNAVAILABLE"):
                self.dry()
            self.assertEqual(self.requests,[self.pins["anchor_worker_id"],subject.NAMES[0]])
            self.assertEqual(row.read_calls,0)

    def verify_create(self,row,**changes):
        zipped=zip_bytes(subject.RECEIPT,canonical(row)+b"\n")
        hd=digest(zipped)
        path=f"/repos/{subject.RELAY}/actions/artifacts/21"
        self.gh_rows[path]={"id":21,"name":"watch-empty-worker-dry-run-10-2","expired":False,
            "digest":"sha256:"+hd,"size_in_bytes":len(zipped),"workflow_run":{
            "id":10,"head_sha":self.workflow_sha,"head_repository_id":subject.RELAY_ID}}
        self.gh_rows[path+"/zip"]=zipped
        args=dict(core_sha=self.core_sha,intent_digest=self.intent_digest,workflow_sha=self.workflow_sha,
                  prior_run="10",prior_attempt="2",receipt_id="21",receipt_digest=hd,now=self.now)
        return subject.verify_create_review(self.gh,**(args | changes))

    def test_create_path_accepts_exact_review_only_then_stops_with_no_cloudflare_traffic(self):
        row=self.dry()
        self.requests.clear()
        with self.assertRaisesRegex(Denied,"RESERVATION_PROTECTED_WRITE_ADAPTER_UNAVAILABLE"):
            self.verify_create(row)
        for substituted in (row | {"closure_attested":True},row | {"run_attempt":"1"},
                            row | {"account_scope_sha256":"0"*64},row | {"unknown":"x"}):
            with self.assertRaisesRegex(Denied,"RESERVATION_DRY_RUN_RECEIPT_UNBOUND"):
                self.verify_create(substituted)
        self.assertEqual(self.requests,[])

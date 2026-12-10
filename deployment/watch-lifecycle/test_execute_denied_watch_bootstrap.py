from base64 import b64decode
from dataclasses import replace
from io import BytesIO
import json
from zipfile import ZipFile
from pathlib import Path
import unittest

from consume_watch_machine_production import Denied, canonical, digest
import execute_denied_watch_bootstrap as ex
from plan_empty_watch_bootstrap import EMPTY
from reserve_private_worker_names import NAMES
import test_select_official_denied_watch_bootstrap as fixture
import read_denied_bootstrap_intent as entry
import publish_denied_bootstrap_qualification as q

ACCOUNT="a"*32


@unittest.skipUnless(fixture.ARTIFACT,"needs genuine saved official archive")
class ExecuteBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.artifact=Path(fixture.ARTIFACT).read_bytes()
        self.now=200_000
        self.owner=True
        self.posts=[]
        self.records={}
        self.response_status=200
        self.revoke_on_tls=False
        self.change_fence_on_tls=None
        self.bad_namespace=False
        self.account=digest(canonical(["DJC-WATCH-RESERVATION-ACCOUNT-V1",ACCOUNT]))
        self.rows=[{"name":name,"worker_id":str(idx+1)*32,"closed":EMPTY} for idx,name in enumerate(NAMES)]
        self.target=canonical({"schema_version":1,"kind":"watch_empty_metadata_readback_v1","account_scope_sha256":self.account,
                               "no_routes_observation_sha256":"b"*64,"workers":self.rows})+b"\n"
        self.p=dict(zip(entry.KEYS,("deployment","execute",fixture.PINS.sha,"release-historical-modeled",
                    fixture.PINS.artifact_id,fixture.PINS.tar_sha256,entry.TARGET,"4.1",entry.PROFILE,"7"*40,"unused")))
        pins=fixture.PINS
        candidate_commit="8"*40
        producer_run,producer_attempt,producer_blob="299","7","3"*40
        candidate=canonical({"schema_version":1,"kind":"watch_denied_first_sqlite_qualification_only_v1",
             "candidate_sha":pins.sha,"artifact_id":pins.artifact_id,"artifact_sha256":pins.tar_sha256,
             "activation_allowed":False,"source":{"tree":pins.tree,"final_workflow_blob":pins.final_workflow_blob,
                 "preparation_workflow_blob":pins.preparation_workflow_blob,"final_run_id":pins.final_run_id,
                 "final_attempt":pins.final_attempt,"preparation_run_id":pins.preparation_run_id,
                 "preparation_attempt":pins.preparation_attempt,"artifact_zip_sha256":pins.zip_sha256,
                 "modules":{r+".mjs":h for r,h,_ in pins.modules}}})
        runtime={"activation_allowed":False,"apple_or_apns_proof":False,
             "assembly_tar_sha256":pins.tar_sha256,"assembly_zip_sha256":pins.zip_sha256,
             "egress_trap_self_checks":1,"evidence_scope":"LOCAL_CLOSED_RUNTIME_ONLY",
             "hosted_artifact_provenance_authenticated":False,"kind":"watch_denied_bootstrap_workerd_qualification_v1",
             "miniflare_version":"5.0.0-beta","module_egress_attempts":0,"production_eligible":False,
             "provider_resources_created":False,"source_sha":pins.sha,
             "workloads":{role:{"configured_bindings":0,"default_404s":7,"module_sha256":sha,
                   "resolved_durable_object_class":True,"sqlite_class":klass} for role,sha,klass in pins.modules}}
        receipt=q.receipt_bytes(pins=pins,core_sha=candidate_commit,core_digest=digest(candidate),
              run_id=producer_run,attempt=producer_attempt,workflow_blob=producer_blob,runtime=runtime)
        self.receipt_digest=digest(receipt)
        archive=BytesIO()
        with ZipFile(archive,"w") as z:
            z.writestr(q.MEMBER,receipt)
        self.receipt_zip=archive.getvalue()
        derived=digest(canonical([ex.SCOPE,pins.sha,pins.zip_sha256,digest(self.target),self.receipt_digest,ex.TAG,
                                    [[r+".mjs",s,c] for r,s,c in pins.modules]]))
        intent= {k:self.p[k] for k in entry.KEYS[:-2]} | {
            "schema_version":1,"kind":entry.KIND,"scope":entry.SCOPE,"activation_allowed":False,
            "executor_intent_sha256":derived,"provider_capture_sha256":digest(self.target),"no_egress_proof_sha256":self.receipt_digest,
            "authorization":{"state":"APPROVED","owner_receipt_sha256":"4"*64,"expires_at_ms":201_000},
            "source":{"tree":pins.tree,"final_workflow_blob":pins.final_workflow_blob,
              "preparation_workflow_blob":pins.preparation_workflow_blob,"final_run_id":pins.final_run_id,
              "final_attempt":pins.final_attempt,"preparation_run_id":pins.preparation_run_id,
              "preparation_attempt":pins.preparation_attempt,"artifact_zip_sha256":pins.zip_sha256,
              "modules":{r+".mjs":s for r,s,_ in pins.modules}}}
        self.p["core_manifest_sha256"]=digest(canonical(intent))
        self.rowsgh=fixture.BASE | {
            f"/repositories/{entry.CORE_ID}":{"id":entry.CORE_ID,"full_name":entry.CORE},
            f"/repos/{entry.CORE}/branches/main":{"protected":True,"commit":{"sha":self.p["core_manifest_sha"]}},
            f"/repos/{entry.CORE}/contents/{entry.PATH}?ref={self.p['core_manifest_sha']}":intent}
        lease_sha=self.p["core_manifest_sha"]
        self.selection_path=f"/repos/{entry.CORE}/contents/{entry.QUALIFICATION_SELECTION}?ref={lease_sha}"
        self.receipt_path=f"/repos/{entry.RELAY}/actions/artifacts/300"
        self.rowsgh.update({
            self.selection_path:{"schema_version":1,"kind":"watch_denied_first_sqlite_qualification_selection_v1",
              "owner_manifest_sha256":self.p["core_manifest_sha256"],"qualification":{
                  "core_qualification_sha":candidate_commit,"core_qualification_sha256":digest(candidate),
                  "producer_run_id":producer_run,"producer_attempt":producer_attempt,"producer_workflow_blob":producer_blob,
                  "artifact_id":"300","artifact_zip_sha256":digest(self.receipt_zip),"receipt_sha256":self.receipt_digest}},
            f"/repos/{entry.CORE}/contents/{q.CANDIDATE}?ref={candidate_commit}":json.loads(candidate),
            f"/repos/{entry.CORE}/contents/{q.CANDIDATE}?ref={lease_sha}":json.loads(candidate),
            f"/repos/{entry.RELAY}/contents/{q.WORKFLOW}?ref={pins.sha}":{
                "path":q.WORKFLOW,"type":"file","sha":producer_blob},
            f"/repos/{entry.RELAY}/actions/runs/{producer_run}/attempts/{producer_attempt}":{
                "id":int(producer_run),"run_attempt":int(producer_attempt),"path":q.WORKFLOW,
                "head_branch":"main","head_sha":pins.sha,"event":"workflow_dispatch","status":"completed",
                "conclusion":"success","head_repository":{"id":entry.RELAY_ID}},
            self.receipt_path:{"id":300,"name":f"watch-denied-bootstrap-qualification-{producer_run}-{producer_attempt}",
                "expired":False,"digest":"sha256:"+digest(self.receipt_zip),"size_in_bytes":len(self.receipt_zip),
                "workflow_run":{"id":int(producer_run),"head_sha":pins.sha,"head_repository_id":entry.RELAY_ID}}
        })
        self.states={r["worker_id"]:ex.Closed(r["worker_id"],r["name"],self.account,(),
                    None,None,None,None,None,None,True,True,True) for r in self.rows}

    def authorize(self,intent):
        return ex.Approval(intent,"1"*64,"2"*64,"3"*64,"4"*64,self.p["core_manifest_sha256"],ex.SCOPE,201_000) if self.owner else None

    def read(self,approval,row):
        return self.states[row["worker_id"]]

    def journal(self,slot):
        return self.records.get(slot,"unseen")

    def burn_once(self,slot,approval):
        if slot in self.records: return False
        self.records[slot]="unknown"
        return True

    def claim(self,approval,slot,worker_id):
        self.assertEqual(self.records[slot],"unknown")
        return ex.Lease(ACCOUNT,"only_offline_test_example",worker_id,approval.intent_digest,approval.writer_principal,slot,201_000)

    def confirm_once(self,slot,state,approval):
        self.assertEqual(self.records[slot],"unknown")
        self.records[slot]="confirmed"
        return True

    def connect(self,host,port,**kw):
        self.assertEqual((host,port),(ex.HOST,443))
        self.assertTrue(kw["context"].check_hostname)
        t=self
        class Mock:
            status=t.response_status
            def connect(self):
                if t.revoke_on_tls: t.owner=False
                if t.change_fence_on_tls is not None:
                    t.change_fence_on_tls()
            def close(self): pass
            def getresponse(self): return self
            def getheader(self,k,d): return "application/json" if k=="Content-Type" else d
            def read(self,limit): return self.raw[:limit]
            def request(self,method,path,*,body,headers):
                i=len(t.posts)
                worker=t.rows[i]["worker_id"]
                role,sha,klass=fixture.TARGETS[i]
                t.assertEqual((method,path),("POST",f"/client/v4/accounts/{ACCOUNT}/workers/workers/{worker}/versions?deploy=true"))
                t.assertEqual(headers["Authorization"],"Bearer only_offline_test_example")
                doc=json.loads(body)
                t.assertEqual(set(doc),{"bindings","compatibility_date","compatibility_flags","main_module","modules","migrations"})
                t.assertEqual(doc["bindings"],[])
                t.assertEqual(doc["main_module"],role+".mjs")
                t.assertEqual(doc["migrations"],{"new_tag":ex.TAG,"new_sqlite_classes":[klass]})
                t.assertEqual(digest(b64decode(doc["modules"][0]["content_base64"])),sha)
                version=f"{i+1:08x}-1111-2222-3333-444444444444"
                t.posts.append(worker)
                t.states[worker]=replace(t.states[worker],versions=(version,),active_version=version,
                   module_sha256=sha,namespace_id=(None if t.bad_namespace else str(i+7)*32),
                   deployment_id="11111111-2222-3333-4444-555555555555",sqlite_class=klass,migration_tag=ex.TAG)
                self.raw=canonical({"success":True,"errors":[],"result":{"id":version}})
        return Mock()

    def submit(self,**changes):
        def gh(path,**options):
            if path==self.receipt_path+"/zip":
                return self.receipt_zip
            return fixture.fake_metadata(self.rowsgh,self.artifact)(path,**options)
        args=dict(gh=gh,requested=self.p,target_bytes=self.target,
                  effects=self,now_ms=lambda:self.now,connect=self.connect)
        return ex.execute_review(**(args|changes))

    def test_exact_official_closed_modules_two_metadata_post_no_edge(self):
        row=self.submit()
        self.assertEqual(self.posts,["1"*32,"2"*32])
        self.assertEqual(list(self.records.values()),["confirmed","confirmed"])
        self.assertFalse(row["edge_changed"] or row["activation_allowed"])
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_PREVIOUS_ATTEMPT_STATUS_ONLY"):
            self.submit()
        self.assertEqual(len(self.posts),2)

    def test_owner_or_custody_missing_stops_without_post(self):
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_PROTECTED_FIRST_DEPLOY_CUSTODY_UNAVAILABLE"):
            self.submit(effects=None)
        self.owner=False
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_FIRST_DEPLOY_NOT_APPROVED"):
            self.submit()
        self.assertEqual(self.posts,[])

    def test_closed_edge_preflight_and_revocation_after_tls(self):
        edge=self.rows[2]["worker_id"]
        saved=self.states[edge]
        self.states[edge]=replace(saved,no_routes_previews_or_external_egress=False)
        with self.assertRaises(Denied):
            self.submit()
        self.states[edge]=saved
        self.revoke_on_tls=True
        with self.assertRaisesRegex(ValueError,"BOOTSTRAP_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
            self.submit()
        self.assertEqual(self.posts,[])
        self.assertEqual(list(self.records.values()),["unknown"])

    def test_fence_change_on_tls_stops_before_first_send(self):
        for index, field in ((0,"exclusive_control_current"),(1,"no_bindings_empty_state"),
                             (2,"no_routes_previews_or_external_egress")):
            with self.subTest(row=index,field=field):
                self.setUp()
                worker=self.rows[index]["worker_id"]
                self.change_fence_on_tls=lambda: self.states.__setitem__(worker,replace(self.states[worker],**{field:False}))
                with self.assertRaisesRegex(ValueError,"BOOTSTRAP_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
                    self.submit()
                self.assertEqual(self.posts,[])
                self.assertEqual(list(self.records.values()),["unknown"])

    def test_prior_worker_changes_during_second_tls(self):
        worker=self.rows[0]["worker_id"]
        def change():
            if len(self.posts)==1:
                self.states[worker]=replace(self.states[worker],namespace_id="f"*32)
        self.change_fence_on_tls=change
        with self.assertRaisesRegex(ValueError,"BOOTSTRAP_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
            self.submit()
        self.assertEqual(self.posts,[worker])
        self.assertEqual(list(self.records.values()),["confirmed","unknown"])

    def test_wrong_namespace_halts_before_broker_no_retry(self):
        self.bad_namespace=True
        with self.assertRaisesRegex(ValueError,"BOOTSTRAP_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
            self.submit()
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_PREVIOUS_ATTEMPT_STATUS_ONLY"):
            self.submit()
        self.assertEqual(self.posts,["1"*32])

    def test_redirect_is_never_followed_or_retried(self):
        self.response_status=307
        with self.assertRaisesRegex(ValueError,"BOOTSTRAP_EFFECT_UNCERTAIN_STOP_STATUS_ONLY"):
            self.submit()
        self.assertEqual(self.posts,["1"*32])

    def test_missing_or_changed_hosted_proof_stops_before_authority_or_journal(self):
        def forbidden(*args):
            raise AssertionError("never reach effect authority or journal")
        self.authorize=forbidden
        self.journal=forbidden
        selection=self.rowsgh[self.selection_path]
        self.rowsgh[self.selection_path]={}
        with self.assertRaisesRegex(Denied,"QUALIFICATION_SELECTION_FIELDS"):
            self.submit()
        self.rowsgh[self.selection_path]=selection
        self.rowsgh[self.selection_path]["qualification"]["receipt_sha256"]="f"*64
        with self.assertRaisesRegex(Denied,"QUALIFICATION_RECEIPT_DIGEST_CHANGED"):
            self.submit()
        self.assertEqual(self.posts,[])
        self.assertEqual(self.records,{})

    def test_no_raw_digest_argument_even_when_owner_manifest_has_digest(self):
        with self.assertRaises(TypeError):
            self.submit(no_egress_proof_sha256=self.receipt_digest)
        self.assertEqual(self.posts,[])
        self.assertEqual(self.records,{})

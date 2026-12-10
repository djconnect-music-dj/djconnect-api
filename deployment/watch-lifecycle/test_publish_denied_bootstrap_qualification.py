from copy import deepcopy
from io import BytesIO
from unittest import TestCase
from zipfile import ZipFile

import publish_denied_bootstrap_qualification as q
from test_qualify_denied_watch_artifact import modeled_successor
from test_select_official_denied_watch_bootstrap import BASE, PINS


class Proof(TestCase):
    def setUp(self):
        self.raw,self.pins=modeled_successor()
        self.candidate_sha="1"*40
        self.owner_sha="2"*40
        self.workflow_blob="3"*40
        self.run="299"
        self.attempt="7"
        p=self.pins
        self.runtime={"activation_allowed":False,"apple_or_apns_proof":False,
             "assembly_tar_sha256":p.tar_sha256,"assembly_zip_sha256":p.zip_sha256,
             "egress_trap_self_checks":1,"evidence_scope":"LOCAL_CLOSED_RUNTIME_ONLY",
             "hosted_artifact_provenance_authenticated":False,"kind":"watch_denied_bootstrap_workerd_qualification_v1",
             "miniflare_version":"5.0.0-beta","module_egress_attempts":0,"production_eligible":False,
             "provider_resources_created":False,"source_sha":p.sha,
             "workloads":{role:{"configured_bindings":0,"default_404s":7,"module_sha256":sha,
                   "resolved_durable_object_class":True,"sqlite_class":klass} for role,sha,klass in p.modules}}
        self.candidate=q.canonical({"schema_version":1,"kind":"watch_denied_first_sqlite_qualification_only_v1",
              "candidate_sha":p.sha,"artifact_id":p.artifact_id,"artifact_sha256":p.tar_sha256,"activation_allowed":False,
              "source":{"tree":p.tree,"final_workflow_blob":p.final_workflow_blob,"preparation_workflow_blob":p.preparation_workflow_blob,
              "final_run_id":p.final_run_id,"final_attempt":p.final_attempt,"preparation_run_id":p.preparation_run_id,
              "preparation_attempt":p.preparation_attempt,"artifact_zip_sha256":p.zip_sha256,
              "modules":{role+".mjs":sha for role,sha,_ in p.modules}}})
        self.sel={"core_qualification_sha":self.candidate_sha,"core_qualification_sha256":q.digest(self.candidate),
                  "producer_run_id":self.run,"producer_attempt":self.attempt,"producer_workflow_blob":self.workflow_blob,
                  "artifact_id":"300"}
        self.receipt=q.receipt_bytes(pins=p,core_sha=self.candidate_sha,core_digest=q.digest(self.candidate),
              run_id=self.run,attempt=self.attempt,workflow_blob=self.workflow_blob,runtime=self.runtime)
        self.rows={}
        for path,row in BASE.items():
            path=path.replace(PINS.sha,p.sha)
            row=deepcopy(row)
            if path.endswith("/branches/main"): row["commit"]["sha"]=p.sha
            if "/git/commits/" in path: row["sha"]=p.sha
            if "/actions/runs/" in path:
                row["head_sha"]=p.sha
                if row["id"]==int(PINS.final_run_id):
                    path=path.replace(PINS.final_run_id,p.final_run_id)
                    row["id"]=int(p.final_run_id)
            if path.endswith("/actions/artifacts/"+p.artifact_id):
                row["name"]="watch-machine-preparation-"+p.sha
                row["digest"]="sha256:"+p.zip_sha256
                row["workflow_run"]["head_sha"]=p.sha
            self.rows[path]=row
        self.rows[f"/repositories/{q.CORE_ID}"]={"id":q.CORE_ID,"full_name":q.CORE}
        self.core_branch=f"/repos/{q.CORE}/branches/main"
        self.rows[self.core_branch]={"protected":True,"commit":{"sha":self.owner_sha}}
        self.src=f"/repos/{q.RELAY}/contents/{q.WORKFLOW}?ref={p.sha}"
        self.rows[self.src]={"path":q.WORKFLOW,"type":"file","sha":self.workflow_blob}
        self.run_path=f"/repos/{q.RELAY}/actions/runs/{self.run}/attempts/{self.attempt}"
        self.rows[self.run_path]={"id":int(self.run),"run_attempt":int(self.attempt),"path":q.WORKFLOW,
              "head_branch":"main","head_sha":p.sha,"event":"workflow_dispatch","status":"completed",
              "conclusion":"success","head_repository":{"id":q.RELAY_ID}}
        self.candidates={sha:self.candidate for sha in (self.candidate_sha,self.owner_sha)}
        self.artifact=f"/repos/{q.RELAY}/actions/artifacts/300"
        self.install_receipt(self.receipt)

    def install_receipt(self,receipt):
        out=BytesIO()
        with ZipFile(out,"w") as z:
            z.writestr(q.MEMBER,receipt)
        self.zip=out.getvalue()
        self.sel |= {"artifact_zip_sha256":q.digest(self.zip),"receipt_sha256":q.digest(receipt)}
        self.rows[self.artifact]={"id":300,"name":f"watch-denied-bootstrap-qualification-{self.run}-{self.attempt}",
            "expired":False,"digest":"sha256:"+q.digest(self.zip),"size_in_bytes":len(self.zip),
            "workflow_run":{"id":int(self.run),"head_sha":self.pins.sha,"head_repository_id":q.RELAY_ID}}

    def gh(self,path,**options):
        if q.CANDIDATE in path:
            return self.candidates[path.split("ref=")[-1]]
        if path==self.artifact+"/zip":
            return self.zip
        if path.endswith(self.pins.artifact_id+"/zip"):
            return self.raw
        return q.canonical(self.rows[path])

    def verify(self):
        return q.review_verified_receipt(self.gh,expected=self.sel,pins=self.pins,core_owner_sha=self.owner_sha)

    def test_exact_reviewable_receipt_not_an_approval(self):
        self.assertEqual(self.verify(),q.digest(self.receipt))
        self.assertIs(q.decode(self.receipt)["execution_authorized"],False)

    def test_drifts_and_swap_with_new_valid_archive_metadata(self):
        changed=q.decode(self.receipt)
        changed["producer_attempt"]="8"
        self.install_receipt(q.canonical(changed)+b"\n")
        with self.assertRaisesRegex(q.Denied,"QUALIFICATION_RECEIPT_BINDING_CHANGED"):
            self.verify()
        self.install_receipt(self.receipt)
        self.candidates[self.owner_sha]=self.candidate+b"\n"
        with self.assertRaisesRegex(q.Denied,"QUALIFICATION_CANDIDATE_DRIFT"):
            self.verify()

    def test_namespace_approval_lookalike_egress_and_source_rejected(self):
        for changed in ({"source_sha":"a"*40},{"module_egress_attempts":1},{"production_eligible":True}):
            doc=q.decode(self.receipt)
            doc["workerd"].update(changed)
            self.install_receipt(q.canonical(doc)+b"\n")
            with self.subTest(changed=changed), self.assertRaises(q.Denied):
                self.verify()

    def test_producer_current_exact_readback_then_closed_run(self):
        self.rows[self.core_branch]["commit"]["sha"]=self.candidate_sha
        self.rows[self.run_path].update(status="in_progress",conclusion=None)
        selected,raw=q.prepare(self.gh,self.candidate_sha,q.digest(self.candidate),self.pins.sha,
              self.run,self.attempt,self.workflow_blob)
        self.assertEqual((selected,raw),(self.pins,self.raw))
        self.rows[self.run_path].update(head_sha="4"*40)
        with self.assertRaisesRegex(q.Denied,"QUALIFICATION_CURRENT_EXACT_RUN_REQUIRED"):
            q.prepare(self.gh,self.candidate_sha,q.digest(self.candidate),self.pins.sha,self.run,self.attempt,self.workflow_blob)

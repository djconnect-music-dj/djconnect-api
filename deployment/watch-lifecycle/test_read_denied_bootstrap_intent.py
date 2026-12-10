from copy import deepcopy
from unittest import TestCase

import read_denied_bootstrap_intent as m


class Intent(TestCase):
    def setUp(self):
        self.p=dict(zip(m.KEYS,("deployment","execute","a"*40,"release-first-watch","12","a"*64,m.TARGET,
                               "4.1",m.PROFILE,"b"*40,"f"*64)))
        self.intent={k:self.p[k] for k in m.KEYS[:-2]} | {
            "schema_version":1,"kind":m.KIND,"scope":m.SCOPE,"activation_allowed":False,
            "executor_intent_sha256":"b"*64,"provider_capture_sha256":"c"*64,"no_egress_proof_sha256":"d"*64,
            "source":{"tree":"c"*40,"final_run_id":"10","final_attempt":"1",
                      "preparation_run_id":"11","preparation_attempt":"2","artifact_zip_sha256":"e"*64,
                      "final_workflow_blob":"d"*40,"preparation_workflow_blob":"e"*40,
                      "modules":{"watch-machine-authority.mjs":"1"*64,"watch-machine-broker.mjs":"2"*64}},
            "authorization":{"state":"APPROVED","owner_receipt_sha256":"f"*64,"expires_at_ms":2000}}
        self.now=1000
        self.rows={}
        for repo,ident,sha in ((m.CORE,m.CORE_ID,self.p["core_manifest_sha"]),
                               (m.RELAY,m.RELAY_ID,self.p["candidate_sha"])):
            self.rows[f"/repositories/{ident}"]={"id":ident,"full_name":repo}
            self.rows[f"/repos/{repo}/branches/main"]={"protected":True,"commit":{"sha":sha}}
        sha=self.p["candidate_sha"]
        self.path=f"/repos/{m.CORE}/contents/{m.PATH}?ref={self.p['core_manifest_sha']}"
        self.rows[f"/repos/{m.RELAY}/git/commits/{sha}"]={"sha":sha,"tree":{"sha":"c"*40}}
        for run,attempt,path in ((10,1,m.FINAL),(11,2,m.ASSEMBLY)):
            self.rows[f"/repos/{m.RELAY}/actions/runs/{run}/attempts/{attempt}"]={
                "id":run,"run_attempt":attempt,"path":path,"head_branch":"main","head_sha":sha,
                "event":"workflow_run","status":"completed","conclusion":"success",
                "head_repository":{"id":m.RELAY_ID}}
        for workflow, blob in ((m.FINAL,"d"*40),(m.ASSEMBLY,"e"*40)):
            self.rows[f"/repos/{m.RELAY}/contents/{workflow}?ref={sha}"]={"path":workflow,"type":"file","sha":blob}
        self.artifact=f"/repos/{m.RELAY}/actions/artifacts/12"
        self.rows[self.artifact]={"id":12,"expired":False,"digest":"sha256:"+"e"*64,
             "name":"watch-machine-preparation-"+sha,"workflow_run":{"id":11,"head_sha":sha,
             "head_repository_id":m.RELAY_ID,"repository_id":m.RELAY_ID,"head_branch":"main"}}

    def check(self,provided=None):
        raw=m.canonical(self.intent)
        locators=self.p | {"core_manifest_sha256":m.digest(raw)} if provided is None else provided
        def read(path,*,raw=False):
            if path==self.path:
                assert raw
                return m.canonical(self.intent)
            return m.canonical(self.rows[path])
        return m.verify_intent(read,locators,self.now)

    def test_fresh_unseen_candidate_locator_passes_but_not_approved(self):
        r=self.check()
        self.assertIs(r["execution_authorized"],False)
        self.assertIs(r["activation_allowed"],False)

    def test_wrong_digest_stale_main_expired_and_unclosed_deny(self):
        with self.assertRaises(m.Denied):
            self.check(self.p)
        changes=[(f"/repos/{m.CORE}/branches/main",{"protected":False}),
                 (f"/repos/{m.RELAY}/branches/main",{"commit":{"sha":"e"*40}}),
                 (self.artifact,{"expired":True}),(self.artifact,{"name":"combined-release"})]
        for path,fields in changes:
            original=deepcopy(self.rows[path])
            self.rows[path].update(fields)
            with self.subTest(path=path,fields=fields),self.assertRaises(m.Denied):
                self.check()
            self.rows[path]=original
        self.intent["activation_allowed"]=True
        with self.assertRaises(m.Denied):
            self.check()
        self.intent["activation_allowed"]=False
        self.now=2000
        with self.assertRaises(m.Denied):
            self.check()

    def test_unsigned_or_nested_alternate_scope_never_matches(self):
        self.intent["authorization"]["state"]="DRAFT"
        with self.assertRaises(m.Denied):
            self.check()
        self.intent["authorization"]["state"]="APPROVED"
        self.intent["scope"]="ROUTE_ACTIVATION"
        with self.assertRaises(m.Denied):
            self.check()

    def test_wrong_role_and_changed_workflow_blob_denied(self):
        self.intent["source"]["modules"]["watch-machine-edge.mjs"]="3"*64
        with self.assertRaises(m.Denied):
            self.check()
        del self.intent["source"]["modules"]["watch-machine-edge.mjs"]
        self.intent["source"]["preparation_workflow_blob"]="9"*40
        with self.assertRaises(m.Denied):
            self.check()

    def test_modeled_successor_verified_bytes_and_role_swap(self):
        from io import BytesIO
        import tarfile
        from zipfile import ZipFile
        from read_denied_bootstrap_intent import read_bound_intent
        from select_official_denied_watch_bootstrap import ROLES, ZIP_MEMBER
        joined={}
        for name,_ in ROLES:
            module=name+".mjs"
            joined[module]=f"export default {{name:{name!r}}};".encode()
            joined[name+".closed.jsonc"]=m.canonical({
                "name":"djc-"+name+"-candidate","main":"./"+module,
                "compatibility_date":"2026-06-20","compatibility_flags":["nodejs_compat"],
                "workers_dev":False,"preview_urls":False,"send_metrics":False,"routes":[]})
        measured={name:m.digest(value) for name,value in joined.items()}
        joined["artifact-proof.json"]=m.canonical({"kind":"shared_watch_machine_preparation_artifact",
                 "source_sha":self.p["candidate_sha"],"final_run_id":"10","activation_allowed":False,
                 "real_provider_egress":False,"live_resources_changed":False,"outputs_sha256":measured})
        output=BytesIO()
        with tarfile.open(fileobj=output,mode="w:gz") as t:
            for name,data in joined.items():
                entry=tarfile.TarInfo(name)
                entry.size=len(data)
                t.addfile(entry,BytesIO(data))
        tar=output.getvalue()
        output=BytesIO()
        with ZipFile(output,mode="w") as z:
            z.writestr(ZIP_MEMBER,tar)
        zip_bytes=output.getvalue()
        self.intent["artifact_sha256"]=self.p["artifact_sha256"]=m.digest(tar)
        self.intent["source"]["artifact_zip_sha256"]=m.digest(zip_bytes)
        self.rows[self.artifact]["digest"]="sha256:"+m.digest(zip_bytes)
        self.intent["source"]["modules"]={name+".mjs":measured[name+".mjs"] for name,_ in ROLES}
        def verify_bytes():
            locators=self.p | {"core_manifest_sha256":m.digest(m.canonical(self.intent))}
            def transport(path,**opts):
                if path == self.path:
                    return m.canonical(self.intent)
                if path == self.artifact+"/zip":
                    return zip_bytes
                return m.canonical(self.rows[path])
            return read_bound_intent(transport,locators,self.now,download=True)
        _,selected,content=verify_bytes()
        self.assertEqual(content,tar)
        self.assertEqual(selected.sha,"a"*40)
        one,two=self.intent["source"]["modules"].values()
        self.intent["source"]["modules"]={ROLES[0][0]+".mjs":two,ROLES[1][0]+".mjs":one}
        with self.assertRaisesRegex(m.Denied,"BOOTSTRAP_MODULE_PIN_MISMATCH"):
            verify_bytes()

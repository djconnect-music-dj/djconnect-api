from dataclasses import replace
from unittest import TestCase

import read_private_stage_custody as subject
from consume_watch_machine_production import Denied,canonical,digest
from stage_watch_machine_private import Authority,Inputs,READ_SCOPE,EFFECT_SCOPE
from test_watch_cloudflare_metadata import Response,uid


class ReadCustodyFixture(TestCase):
    def setUp(self):
        self.now=100_000
        self.plans={role:{"script":"fixture-private-"+role.replace("_","-"),
                          "worker_id":f"{i+1:032x}","deployment_id":uid(i+1),"version_id":uid(i+10)}
                    for i,role in enumerate(subject.ROLES)}
        self.plan={"schema_version":1,"kind":"watch_machine_private_stage_custody_pins_v1",
                   "account_id":"a"*32,"scripts":self.plans,"isolation_sha256":"b"*64}
        self.raw=canonical(self.plan)
        rollback=digest(canonical(["DJC-WATCH-PRIVATE-ROLLBACK-POINTER-V1",self.plan["account_id"],self.plans]))
        self.inputs=Inputs("a"*40,"c"*64,"d"*64,"e"*64,"f"*64,rollback,self.now+20_000)
        self.authority=Authority(self.inputs,digest(self.raw),"ab"*32,"bc"*32,READ_SCOPE,EFFECT_SCOPE,self.now+10_000)
        self.fence=subject.CustodyFence(digest(self.raw),None,(),rollback,True,
            self.authority.independent_reader_identity_sha256,self.authority.independent_effect_identity_sha256,
            "ca"*32,self.now,self.now+4_000,self.plan["isolation_sha256"])
        self.responses={}
        self.calls=[]
        self.mutable_after_first=False
        for role,config in self.plans.items():
            base=self.path(role)
            self.responses[base+"/subdomain"]={"enabled":False,"previews_enabled":False}
            self.responses[base+"/deployments/"+config["deployment_id"]]={
                 "id":config["deployment_id"],"strategy":"percentage",
                 "versions":[{"version_id":config["version_id"],"percentage":100.0}],
            }

    def path(self,role):
        return "/client/v4/accounts/"+self.plan["account_id"]+"/workers/scripts/"+self.plans[role]["script"]

    def capture(self,_authority):
        if self.mutable_after_first and len(self.calls) > 0:
            return replace(self.fence,exclusive_owner_lock_sha256="ab"*32)
        return self.fence

    def connection(self,host,timeout):
        fixture=self
        class MockConnection:
            def request(self,method,path,headers):
                fixture.assertEqual(host,"api.cloudflare.com")
                fixture.assertEqual(method,"GET")
                fixture.assertIn(path,fixture.responses)
                fixture.assertNotIn("service_tokens",path)
                fixture.assertNotIn("api.cloudflare.com",path)
                fixture.calls.append(path)
                self.path=path

            def getresponse(self):
                return Response(fixture.responses[self.path])

            def close(self):
                pass
        return MockConnection()

    def observe(self,**changes):
        args=dict(authority=self.authority,token="fixture-read-only-scoped-credential",
                  capture_custody=self.capture,now_ms=lambda:self.now,connection=self.connection)
        return subject.observe_private_scope(self.raw,**(args | changes))

    def test_exact_closed_preview_and_historical_pointer_gets_only_with_independent_live_proof(self):
        result=self.observe()
        self.assertEqual(len(self.calls),8)
        self.assertEqual(result.active_pointer_sha256,self.inputs.rollback_digest)
        self.assertFalse(result.public_route_present or result.default_provider_egress or result.public_fallback)
        self.assertIsNone(result.candidate_sha256)

    def test_historical_and_subdomain_alone_never_mark_current_or_isolated(self):
        for changed in (
            {"declaration_current":False},
            {"current_active_pointer_sha256":"0"*64},
            {"independently_verified_isolation_sha256":"0"*64},
            {"scoped_reader_identity_sha256":self.authority.independent_effect_identity_sha256},
            {"exclusive_owner_lock_sha256":"0"*64},
            {"expires_at_ms":self.now},
        ):
            with self.assertRaises(Denied):
                self.observe(capture_custody=lambda _:replace(self.fence,**changed))
        with self.assertRaises(Denied):
            self.observe(capture_custody=None)
        with self.assertRaises(Denied):
            self.observe(authority=replace(self.authority,resource_scope_sha256="77"*32))
        self.assertEqual(self.calls,[])

    def test_preview_enabled_and_changed_active_distribution_rejected(self):
        path=self.path("api")+"/subdomain"
        self.responses[path]["previews_enabled"]=True
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_CLOUDFLARE_PREVIEW_NOT_CLOSED"):
            self.observe()
        self.responses[path]["previews_enabled"]=False
        row=self.responses[self.path("api")+"/deployments/"+self.plans["api"]["deployment_id"]]
        for versions in ([{"version_id":uid(100),"percentage":100}],
                         [{"version_id":self.plans["api"]["version_id"],"percentage":40}],
                         [{"version_id":self.plans["api"]["version_id"],"percentage":True}]):
            row["versions"]=versions
            with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_CLOUDFLARE_PINNED_DEPLOYMENT_MISMATCH"):
                self.observe()

    def test_never_deployed_preexisting_worker_shell_can_be_observed_without_creating_or_binding_anything(self):
        shell = self.plans["watch_edge"]
        shell["deployment_id"] = shell["version_id"] = None
        self.raw = canonical(self.plan)
        rollback=digest(canonical(["DJC-WATCH-PRIVATE-ROLLBACK-POINTER-V1",self.plan["account_id"],self.plans]))
        self.inputs=replace(self.inputs,rollback_digest=rollback)
        self.authority=replace(self.authority,inputs=self.inputs,resource_scope_sha256=digest(self.raw))
        self.fence=replace(self.fence,pin_digest=digest(self.raw),current_active_pointer_sha256=rollback)
        path="/client/v4/accounts/"+self.plan["account_id"]+"/workers/workers/"+shell["worker_id"]
        self.responses[path]={"id":shell["worker_id"],"name":shell["script"],"deployed_on":None,
                              "subdomain":{"enabled":False,"previews_enabled":False}}
        self.observe()
        self.assertIn(path,self.calls)
        self.assertEqual(len(self.calls),7)
        self.responses[path]["deployed_on"]="2026-12-10T00:00:00Z"
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_CLOUDFLARE_EMPTY_WORKER_MISMATCH"):
            self.observe()

    def test_owner_fence_loss_stops_before_next_get(self):
        self.mutable_after_first=True
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_CLOUDFLARE_CUSTODY_CHANGED"):
            self.observe()
        self.assertEqual(len(self.calls),1)

    def test_existing_exact_candidate_requires_immutable_version_and_etag_for_every_role(self):
        versions=tuple(subject.RetainedVersion(role,uid(100+i),"fixture-etag-"+str(i))
                       for i,role in enumerate(subject.ROLES))
        self.fence=replace(self.fence,candidate_sha256=self.inputs.artifact_sha256,private_versions=versions)
        for v in versions:
            self.responses[self.path(v.role)+"/versions/"+v.version_id]={"id":v.version_id,
                "resources":{"script":{"etag":v.provider_etag},"nonretained_secret":"must not export"}}
        result=self.observe()
        self.assertEqual(len(self.calls),12)
        self.assertEqual(result.candidate_sha256,self.inputs.artifact_sha256)
        self.assertEqual(result.version_pointer_sha256,result.private_version_set_sha256)
        v=versions[-1]
        self.responses[self.path(v.role)+"/versions/"+v.version_id]["resources"]["script"]["etag"]="wrong"
        with self.assertRaisesRegex(Denied,"PRIVATE_STAGE_CLOUDFLARE_PINNED_VERSION_MISMATCH"):
            self.observe()

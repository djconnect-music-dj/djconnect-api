from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest
from zipfile import ZipFile

import consume_watch_machine_production as subject


def zip_bytes(name, payload):
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr(name, payload)
    return stream.getvalue()


def tar_bytes(members):
    stream = BytesIO()
    with tarfile.open(fileobj=stream,mode="w:gz") as archive:
        for name,payload in members.items():
            item = tarfile.TarInfo(name)
            item.size = len(payload)
            archive.addfile(item,BytesIO(payload))
    return stream.getvalue()


class OfflineWorkflowFixture(unittest.TestCase):
    def setUp(self):
        self.now = 12_345_678
        core, relay = subject.CORE, subject.RELAY
        self.core_sha, self.relay_sha, self.workflow_sha = "b"*40, "a"*40, "c"*40
        self.r = dict(source_sha=self.relay_sha,artifact_id="30",final_run_id="10",final_run_attempt="2",
                      builder_run_id="20",builder_run_attempt="1",builder_workflow_sha=self.relay_sha,builder_workflow_blob="d"*40)
        self.evidence = {"schema_version":1,"kind":"combined_relay_protected_production_candidate_v1",
                         "release_scope":"ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE","channels":subject.CHANNELS,
                         "source_sha":self.relay_sha,"final_run_id":"10","final_run_attempt":"2","builder_run_id":"20",
                         "builder_run_attempt":"1","activation_allowed":False}
        self.m = {"schema_version":1,"kind":"watch_machine_combined_production_release",
                  "release_scope":"ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE","release_profile":"INTERNAL_RELEASE",
                  "channels":subject.CHANNELS,"manifest_id":"release-offline-fixture","relay":self.r,
                  "rollback_digest":"b"*64,"custody_metadata_digest":"c"*64}
        self.responses = {
            "/repositories/1258575431":{"id":1258575431,"full_name":core},
            "/repositories/1275206655":{"id":1275206655,"full_name":relay},
            f"/repos/{core}/branches/main":{"protected":True,"commit":{"sha":self.core_sha}},
            f"/repos/{relay}/branches/main":{"protected":True,"commit":{"sha":self.relay_sha}},
            f"/repos/{relay}/contents/{subject.BUILDER}?ref={self.relay_sha}":{"sha":self.r["builder_workflow_blob"]},
            f"/repos/{relay}/actions/runs/10/attempts/2":self.fixture_run(10,2,subject.FINAL,self.relay_sha,"workflow_run"),
            f"/repos/{relay}/actions/runs/20/attempts/1":self.fixture_run(20,1,subject.BUILDER,self.relay_sha,"workflow_run"),
        }
        self.calls = []
        self.install_candidate("integrated-relay-release-evidence.json",self.evidence)

    def fixture_run(self, rid, attempt, path, sha, event):
        return {"id":rid,"run_attempt":attempt,"path":path,"head_branch":"main","head_sha":sha,"event":event,
                "status":"completed","conclusion":"success","head_repository":{"id":subject.RELAY_ID}}

    def install_manifest(self):
        lease = self.now+1_000
        self.m.pop("approval",None)
        transcript = subject.digest(subject.canonical(self.m | {"approval_expires_at_ms":lease}))
        self.m["approval"] = {"state":"APPROVED","expires_at_ms":lease,"transcript_sha256":transcript}
        raw = subject.canonical(self.m)
        self.manifest_digest = subject.digest(raw)
        self.responses[f"/repos/{subject.CORE}/contents/{subject.MANIFEST}?ref={self.core_sha}"] = raw

    def install_candidate(self, name, evidence, *, omit=None, bind=None):
        members = {member:b"synthetic immutable module" for member in subject.INTEGRATED_RUNTIME_MEMBERS}
        members["integrated-bindings.json"] = subject.canonical(subject.CLOSED_BINDINGS if bind is None else bind)
        proof = evidence | {"member_sha256": {member:subject.digest(data) for member,data in members.items()}}
        if omit is not None:
            members.pop(omit)
        data = tar_bytes(members | {name:subject.canonical(proof)})
        zipped = zip_bytes(subject.ARTIFACT_MEMBER,data)
        self.r["artifact_runnable_sha256"] = subject.digest(data)
        self.r["artifact_zip_sha256"] = subject.digest(zipped)
        self.install_artifact("30",f"integrated-relay-production-{self.relay_sha}-1",20,self.relay_sha,zipped)
        self.install_manifest()

    def install_artifact(self, aid, name, rid, sha, zipped):
        path = f"/repos/{subject.RELAY}/actions/artifacts/{aid}"
        self.responses[path] = {"id":int(aid),"name":name,"expired":False,"digest":"sha256:"+subject.digest(zipped),
                                "size_in_bytes":len(zipped),"workflow_run":{"id":rid,"head_sha":sha,
                                                                           "head_repository_id":subject.RELAY_ID}}
        self.responses[path+"/zip"] = zipped

    def gh(self, route, **_kwargs):
        self.calls.append(route)
        if route not in self.responses:
            raise subject.Denied("github_evidence_missing_or_unreadable")
        result = self.responses[route]
        return result if type(result) is bytes else subject.canonical(result)

    def inventory(self, **overrides):
        args = dict(core_sha=self.core_sha,manifest_digest=self.manifest_digest,artifact_id="30",
                    workflow_sha=self.workflow_sha,own_run="40",own_attempt="1",now=self.now)
        return subject.inventory(self.gh,**(args | overrides))

    def test_inventory_contains_only_mapped_evidence_no_permission(self):
        row = self.inventory()
        self.assertEqual(row["relay"],self.r)
        self.assertEqual(row["next_gate"],"PROTECTED_PRODUCTION_CUSTODY_ADAPTER_UNAVAILABLE")
        self.assertFalse(row["provider_inventory_verified"])
        self.assertFalse(row["activation_allowed"])
        self.assertTrue(all(call.startswith(("/repositories/","/repos/")) for call in self.calls))

    def test_legacy_or_preparation_archives_remain_rejected_even_with_matched_authenticated_digest(self):
        self.install_candidate("integrated-preparation-proof.json",{"kind":"integrated_relay_preparation_artifact","activation_allowed":False})
        with self.assertRaisesRegex(subject.Denied,"combined_production_builder_evidence_unavailable"):
            self.inventory()
        self.install_candidate("integrated-relay-release-evidence.json",self.evidence | {"channels":subject.CHANNELS[:-1]})
        with self.assertRaisesRegex(subject.Denied,"combined_production_builder_evidence_unavailable"):
            self.inventory()
        self.install_candidate("integrated-relay-release-evidence.json",self.evidence,omit="watch-machine-edge.mjs")
        with self.assertRaisesRegex(subject.Denied,"combined_production_builder_evidence_unavailable"):
            self.inventory()

    def test_never_accepts_routes_provider_or_unexpected_binding_contents_even_with_exact_hash(self):
        for changed in ({"routes":["*.example.com/*"]},{"public_fallback":True},{"provider_egress":True},{"credential":"not-admitted"}):
            self.install_candidate(subject.INTEGRATED_EVIDENCE_MEMBER,self.evidence,bind=subject.CLOSED_BINDINGS | changed)
            with self.assertRaisesRegex(subject.Denied,"integrated_bindings_not_closed"):
                self.inventory()

    def test_unbound_manifest_artifact_sha_attempt_and_candidate_are_rejected(self):
        for changed in ({"artifact_id":"31"},{"manifest_digest":"0"*64},{"core_sha":"0"*40},{"now":self.now+1_000}):
            with self.assertRaises(subject.Denied):
                self.inventory(**changed)
        cases = [
            (f"/repos/{subject.RELAY}/actions/runs/20/attempts/1","run_attempt",2),
            (f"/repos/{subject.RELAY}/actions/artifacts/30","expired",True),
            (f"/repos/{subject.RELAY}/branches/main","protected",False),
            (f"/repos/{subject.RELAY}/contents/{subject.BUILDER}?ref={self.relay_sha}","sha","1"*40),
        ]
        for path,key,value in cases:
            original = self.responses[path][key]
            self.responses[path][key] = value
            with self.assertRaises(subject.Denied):
                self.inventory()
            self.responses[path][key] = original

    def test_stage_and_activate_refuse_after_genuine_matching_fixture_inventory(self):
        clean = self.inventory()
        self.responses[f"/repos/{subject.RELAY}/actions/runs/40/attempts/1"] = self.fixture_run(
            40,1,subject.WORKFLOW,self.workflow_sha,"workflow_dispatch") | {"workflow_id":14}
        self.responses[f"/repos/{subject.RELAY}/actions/workflows/watch-machine-production.yml"] = {"id":14}
        for phase in ("private-stage","activate"):
            for drift in (False,True):
                row = clean | ({"manifest_id":"release-other"} if drift else {})
                zipped = zip_bytes(subject.RECEIPT_MEMBER,subject.canonical(row)+b"\n")
                self.install_artifact("55","watch-machine-inventory-40-1",40,self.workflow_sha,zipped)
                with self.assertRaisesRegex(subject.Denied,"inventory_receipt_unbound" if drift else
                                            "PROTECTED_PRODUCTION_CUSTODY_ADAPTER_UNAVAILABLE"):
                    subject.activate_or_stage(self.gh,clean | {"inventory_run_id":"60"},phase=phase,
                        receipt_id="55",receipt_digest=subject.digest(zipped),inventory_run="40",inventory_attempt="1")

    def test_cli_wrong_runner_is_actionably_blocked_no_artifact_written(self):
        tool=Path(subject.__file__)
        result=subprocess.run([sys.executable,str(tool),"--phase","inventory","--core-sha",self.core_sha,
                               "--manifest-digest",self.manifest_digest,"--artifact-id","30","--output","prohibited-receipt.json"],
                              capture_output=True,env={})
        self.assertEqual(result.returncode,2)
        self.assertEqual(result.stderr.strip(),b"protected_dispatch_identity")
        self.assertFalse(Path("prohibited-receipt.json").exists())

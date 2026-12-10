from dataclasses import replace
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

file = Path(__file__).with_name("prepare-integrated-relay.py")
spec = importlib.util.spec_from_file_location("integrated_relay",file)
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)

def data(v):
    return m.canonical(v)

def zipped(name, raw):
    b = io.BytesIO()
    with zipfile.ZipFile(b,"w") as archive:
        archive.writestr(name,raw)
    return b.getvalue()

def hh(v):
    return m.sha(v.encode("ascii"))

class DeterministicClosedPreparation(unittest.TestCase):
    def setUp(self):
        self.source = "7"*40
        self.api = {"release/bundle/index.js":b"const RELEASE_SHA = '"+self.source.encode()+b"';",
                    "release/wrangler.jsonc":data({"name":"djconnect-api","vars":{},
                       "d1_databases":[{"binding":"DB","migrations_dir":"migrations"}]}),
                    "release/migrations/0040_fixture.sql":b"CREATE TABLE synthetic_catalog (n INTEGER);"}
        self.watch = {k:b"fixture" for k in ("LICENSE","THIRD_PARTY_NOTICES.md","THIRD_PARTY_LICENSES_V1.md")}
        self.watch["watch-machine-assembly-plan-v1.json"] = data({
            "status":"BLOCKED_PENDING_PROTECTED_RESOURCE_READBACK","activation_allowed":False,
            "release_scope":"ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE",
            "access":{"issuer":None,"audience":None,"bridge_service_identity":None,"endpoint":None,
                      "http_path":"/v1/watch/moments/machine","authorize_per_ha":False}})
        for part in m.WATCH_PARTS:
            file = f"watch-machine-{part}.mjs"
            ref = m.closed_config(part,"./"+file)
            ref["name"] = f"djc-watch-machine-{part}-candidate"
            self.watch[file] = m.DENY
            self.watch[f"watch-machine-{part}.closed.jsonc"] = data(ref)
        self.watch_proof = {"kind":"shared_watch_machine_preparation_artifact","source_sha":self.source,
                            "final_run_id":"92","activation_allowed":False,"real_provider_egress":False,
                            "live_resources_changed":False}
        self.package()

    def package(self):
        self.watch.pop("artifact-proof.json",None)
        self.watch["artifact-proof.json"] = data(self.watch_proof | {"outputs_sha256":{k:m.sha(v) for k,v in self.watch.items()}})
        self.api_tar,self.watch_tar=m._finish(self.api),m._finish(self.watch)
        self.api_zip = zipped("djconnect-api-release.tar.gz",self.api_tar)
        self.watch_zip = zipped("watch-machine-assembly.tar.gz",self.watch_tar)
        self.readback=m.Readback(self.source,"a"*40,"92","123",m.sha(self.api_zip),m.sha(self.api_tar),"124",m.sha(self.watch_zip),
                                 m.sha(self.watch_tar),"8"*40,"125",hh("rollback"),hh("old-worker"),
                                 (("0040_fixture.sql",m.sha(self.api["release/migrations/0040_fixture.sql"])),))

    def prepare(self, **kw):
        return m.prepare(**({"readback":self.readback,"api_zip":self.api_zip,"watch_zip":self.watch_zip}|kw))

    def select(self, r, pin):
        return m.Selector(r.source,r.final_run,pin,hh("protected-reviewed-binding"),hh("trusted-controller-proof"))

    def joint(self, selected):
        return m.JointQualification(selected.source,selected.final_run,selected.input_set_digest,selected.binding_review_digest,
             selected.controller_receipt_digest,hh("signed-release"),hh("closed-joint"),m.CHANNELS,m.WATCH_ACTIONS,
             m.NEGATIVES,(hh("ha-a"),hh("ha-b")),0)

    def test_exact_package_preserves_original_api_and_watch_bytes_and_default_denial(self):
        def must_not_call(_):
            self.fail("unselected composition must never ask for canary")
        raw, proof=self.prepare(verify_joint=must_not_call)
        self.assertEqual(self.prepare()[0],raw)
        self.assertEqual(proof["result"],"CLOSED_PROTECTED_SELECTOR_UNBOUND")
        self.assertFalse(proof["production_eligible"])
        self.assertFalse(proof["activation_allowed"])
        files=m.bounded_tar(raw)
        self.assertEqual(files["attested-inputs/djconnect-api-release.tar.gz"],self.api_tar)
        self.assertEqual(files["watch/watch-machine-edge.mjs"],self.watch["watch-machine-edge.mjs"])
        self.assertEqual(files["closed/api-denied.mjs"],m.DENY)
        self.assertFalse(json.loads(files["closed/api.wrangler.jsonc"])["workers_dev"])
        self.assertNotIn("d1_databases",json.loads(files["closed/api.wrangler.jsonc"]))
        self.assertEqual(proof["source"]["frozen_rollback"]["archive_sha256"],self.readback.rollback_tar_digest)
        self.assertEqual(proof["files_sha256"],{k:m.sha(v) for k,v in files.items() if not k.endswith("integrated-preparation-proof.json")})

    def test_genuine_port_shape_only_upgrades_evidence_and_never_eligibility(self):
        self.assertEqual(self.prepare(select_protected=self.select)[1]["result"],"CLOSED_JOINT_QUALIFICATION_NOT_BOUND")
        raw, proof = self.prepare(select_protected=self.select,verify_joint=self.joint)
        self.assertEqual(proof["result"],"CLOSED_JOINT_NO_PROVIDER_EVIDENCE_BOUND")
        self.assertEqual(proof["joint_evidence_digest"],hh("closed-joint"))
        self.assertFalse(proof["production_eligible"])
        self.assertFalse(proof["activation_allowed"])
        self.assertEqual(m.bounded_tar(raw)["closed/api-denied.mjs"],m.DENY)

    def test_rejects_mismatched_sha_final_or_noncanonical_compiled_config(self):
        for changed in ({"source":"9"*40},{"source_tree":"not-a-tree"},{"final_run":"91"},{"api_zip_digest":hh("different")},
                        {"watch_tar_digest":hh("different")},{"rollback_source":self.source},
                        {"rollback_artifact":"123"},{"exact_migrations":()}):
            with self.subTest(changed=changed), self.assertRaises((ValueError,KeyError)):
                self.prepare(readback=replace(self.readback,**changed))
        self.watch["watch-machine-edge.closed.jsonc"]=data(json.loads(self.watch["watch-machine-edge.closed.jsonc"]) |
                                                           {"workers_dev":True})
        self.package()
        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_role_and_input_selector_and_cross_pair_cannot_bind(self):
        with self.assertRaises(ValueError):
            self.prepare(select_protected=lambda r,p:replace(self.select(r,p),input_set_digest=hh("another artifact")))
        for bad in ({"channels":m.CHANNELS-{"moments"}},{"machine_actions":m.WATCH_ACTIONS-{"pre_key_scope"}},
                    {"negative_cases":m.NEGATIVES-{"wrong_realm"}},{"outbound_provider_attempts":1},
                    {"binding_review_digest":hh("wrong")},{"controller_receipt_digest":hh("a different trust root")},
                    {"installation_pair_digests":(hh("ha-x"),hh("ha-x"))}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.prepare(select_protected=self.select,verify_joint=lambda p:replace(self.joint(p),**bad))

    def test_archive_shape_and_bypass_fields_do_not_sneak_in(self):
        self.watch["../not-a-file"]=b"outside"
        self.package()
        with self.assertRaises(ValueError):
            self.prepare()
        self.watch.pop("../not-a-file")
        self.api["release/wrangler.jsonc"]=data({"name":"djconnect-api","vars":{"PROJECT_RELEASE_CATALOG_AUTHORITY":"test-forbidden"},
                       "d1_databases":[{"binding":"DB","migrations_dir":"migrations"}]})
        self.package()
        with self.assertRaises(ValueError):
            self.prepare()

if __name__ == "__main__":
    unittest.main()

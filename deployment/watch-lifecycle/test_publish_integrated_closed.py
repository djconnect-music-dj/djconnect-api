"""Contract tests only: synthetic transport never creates a hosted proof."""
import copy
from io import BytesIO
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import publish_integrated_closed as g

RELAY_SOURCE, RELAY_TREE, CORE_MAIN, CORE_ORIGIN, BLOB = [c*40 for c in "abcde"]
TOOLCHAIN = "f"*64
COORDS = dict(source_sha=RELAY_SOURCE, final_run_id="10", final_run_attempt="1",
              builder_run_id="20", builder_run_attempt="2")
COMPILED = {name: name.encode() for name in g.COMPILED}
CASE_NOW = 10_000
CORE_ROOT = f"/repos/{g.CORE}"
BRANCH = f"{CORE_ROOT}/branches/main"
DIRECTORY = f"{CORE_ROOT}/contents/{g.SELECTOR_DIR}"
SELECTOR = f"{DIRECTORY}/{g.SELECTOR}?ref={CORE_MAIN}"
ARTIFACT = f"{CORE_ROOT}/actions/artifacts/40"
RUN = f"{CORE_ROOT}/actions/runs/30/attempts/1"


def result(**updates):
    return dict(schema_version=1, kind="core_independent_relay_joint_no_egress_v1",
        relay_repository_id=g.RELAY_ID, relay_source_sha=RELAY_SOURCE, relay_source_tree=RELAY_TREE,
        final_run_id="10", final_run_attempt="1", toolchain_sha256=TOOLCHAIN,
        module_sha256={k:g.digest(v) for k,v in COMPILED.items()},
        channels=g.CHANNELS, watch_actions=list(g.ACTIONS), negatives=list(g.NEGATIVES),
        installation_pair_sha256=["1"*64,"2"*64], outbound_provider_attempts=0,
        activation_allowed=False) | updates


def fixture(proof=None):
    raw = g.canonical(proof if proof is not None else result())
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr(g.JOINT_MEMBER, raw)
    archive_bytes = stream.getvalue()
    zip_digest = g.digest(archive_bytes)
    selector = dict(schema_version=1, kind="core_protected_relay_joint_no_egress_selector_v1",
        relay_source_sha=RELAY_SOURCE, relay_source_tree=RELAY_TREE, final_run_id="10",
        final_run_attempt="1", toolchain_sha256=TOOLCHAIN, joint_run_sha=CORE_ORIGIN,
        joint_run_id="30", joint_run_attempt="1", joint_workflow_blob=BLOB,
        joint_artifact_id="40", joint_artifact_zip_sha256=zip_digest, joint_proof_sha256=g.digest(raw),
        expires_at_ms=CASE_NOW+1000)
    return {
        f"/repositories/{g.CORE_ID}":dict(id=g.CORE_ID,full_name=g.CORE),
        BRANCH:dict(protected=True,commit=dict(sha=CORE_MAIN)),
        f"{DIRECTORY}?ref={CORE_MAIN}":[dict(name=g.SELECTOR,type="file")],
        SELECTOR:selector,
        f"{CORE_ROOT}/compare/{CORE_ORIGIN}...{CORE_MAIN}":dict(base_commit=dict(sha=CORE_ORIGIN),
             merge_base_commit=dict(sha=CORE_ORIGIN),status="ahead"),
        f"{CORE_ROOT}/contents/{g.JOINT_WORKFLOW}?ref={CORE_ORIGIN}":dict(path=g.JOINT_WORKFLOW,type="file",sha=BLOB),
        f"{CORE_ROOT}/actions/workflows/{g.JOINT_WORKFLOW.rsplit('/',1)[1]}":dict(id=100),
        RUN:dict(id=30,run_attempt=1,head_sha=CORE_ORIGIN,workflow_id=100,path=g.JOINT_WORKFLOW,
                 head_branch="main",event="workflow_dispatch",status="completed",conclusion="success",
                 head_repository=dict(id=g.CORE_ID)),
        RUN+"/jobs?per_page=30":dict(total_count=1,jobs=[dict(name=g.JOINT_JOB,head_sha=CORE_ORIGIN,
            run_id=30,run_attempt=1,status="completed",conclusion="success",
            steps=[dict(name=n,status="completed",conclusion="success") for n in g.JOINT_STEPS])]),
        ARTIFACT:dict(id=40,name="core-relay-joint-no-egress-30-1",expired=False,digest="sha256:"+zip_digest,
            size_in_bytes=len(archive_bytes),workflow_run=dict(id=30,head_sha=CORE_ORIGIN,head_repository_id=g.CORE_ID)),
        ARTIFACT+"/zip":archive_bytes,
    }


def transport(data, reads):
    def get(path, **keywords):
        reads.append(path)
        v=data[path]
        return v if isinstance(v,bytes) else g.canonical(v)
    return get


class PublishingTests(unittest.TestCase):
    def invoke(self, data, reads=None, now=CASE_NOW):
        return g.publish(transport(data, [] if reads is None else reads), coordinates=COORDS, source_tree=RELAY_TREE,
                         workflow_blob=BLOB, toolchain=TOOLCHAIN, compiled=COMPILED, now=lambda:now)

    def test_missing_selector_is_safe_and_does_not_read_proof_or_package(self):
        data=fixture()
        data[f"{DIRECTORY}?ref={CORE_MAIN}"]=[]
        reads=[]
        with patch.object(g,"verify_authoritative_inputs") as upstream, patch.object(g,"package_closed") as package:
            self.assertIsNone(self.invoke(data,reads))
            upstream.assert_called_once()
            package.assert_not_called()
        self.assertNotIn(SELECTOR, reads)
        self.assertNotIn(ARTIFACT, reads)

    def test_independent_same_byte_authority_calls_closed_package(self):
        reads=[]
        with patch.object(g,"verify_authoritative_inputs") as upstream:
            name, member_name, raw = self.invoke(fixture(),reads)
        self.assertEqual(name,f"integrated-relay-production-{RELAY_SOURCE}-2")
        self.assertEqual(member_name,"integrated-relay-release.tar.gz")
        self.assertGreater(len(raw),0)
        self.assertEqual(upstream.call_count,2)
        self.assertEqual(reads.count(ARTIFACT+"/zip"),2)
        self.assertFalse(any("/repos/djconnect-music-dj/djconnect-api/actions/artifacts" in p for p in reads))

    def test_proof_cannot_relabel_stale_partial_or_active_evidence(self):
        for delta in (dict(relay_source_sha="9"*40),dict(final_run_attempt="2"),
                dict(module_sha256={"relay-api.mjs":"1"*64}),dict(outbound_provider_attempts=1),
                dict(outbound_provider_attempts=False),dict(channels=g.CHANNELS[:-1]),
                dict(watch_actions=list(g.ACTIONS[:-1])),dict(negatives=list(g.NEGATIVES[:-1])),
                dict(installation_pair_sha256=["1"*64,"1"*64]),dict(activation_allowed=True)):
            with self.subTest(delta=delta),patch.object(g,"verify_authoritative_inputs"), self.assertRaises(g.Denied):
                self.invoke(fixture(result(**delta)))

    def test_wrong_workflow_repository_job_or_zip_denies(self):
        cases=[(RUN,"id",20),(RUN,"event","workflow_run"),(RUN,"head_repository",{"id":g.RELAY_ID}),
               (ARTIFACT,"expired",True),(ARTIFACT,"workflow_run",{"id":20}),
               (BRANCH,"protected",False),(SELECTOR,"joint_workflow_blob","7"*40)]
        for path,key,value in cases:
            data=fixture()
            data[path][key]=value
            with self.subTest(key=key),patch.object(g,"verify_authoritative_inputs"), self.assertRaises(g.Denied):
                self.invoke(data)
        for override in ("job","zip"):
            data=fixture()
            if override=="job":
                data[RUN+"/jobs?per_page=30"]["jobs"][0]["steps"][1]["conclusion"]="skipped"
            else:
                data[ARTIFACT+"/zip"]+=b"extra"
            with self.subTest(override=override),patch.object(g,"verify_authoritative_inputs"), self.assertRaises(g.Denied):
                self.invoke(data)

    def test_expired_selector_and_core_main_change_fail_closed(self):
        data=fixture()
        with patch.object(g,"verify_authoritative_inputs"),self.assertRaises(g.Denied):
            self.invoke(data,now=CASE_NOW+2000)
        original=transport(copy.deepcopy(data), [])
        calls=0
        def drift(path,**kwargs):
            nonlocal calls
            if path==BRANCH:
                calls+=1
                if calls==4:
                    return g.canonical(dict(protected=True,commit=dict(sha="9"*40)))
            return original(path,**kwargs)
        with patch.object(g,"verify_authoritative_inputs"),self.assertRaises(g.Denied):
            g.publish(drift,coordinates=COORDS,source_tree=RELAY_TREE,workflow_blob=BLOB,toolchain=TOOLCHAIN,
                      compiled=COMPILED,now=lambda:CASE_NOW)

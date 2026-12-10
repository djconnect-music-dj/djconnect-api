from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
import copy
import os
import unittest
from zipfile import ZipFile

from consume_watch_machine_production import Denied, FINAL, RELAY, RELAY_ID, canonical, check_integrated_artifact
import select_official_denied_watch_bootstrap as selector
from dataclasses import replace
b=SimpleNamespace(
 SOURCE="6f6ae6b430447369c213500fb11ff22f9d800148", SOURCE_TREE="811d1ca7a52e977b406fccd52fe9da47b1dc49ea",
 FINAL_ID="48505427839",ASSEMBLY_ID="48505490384",ARTIFACT_ID="16383331237",
 FINAL_BLOB="e671e7f5dd4a4e3b515c8685c00ca02fa728ecfa",
 ASSEMBLY_BLOB="5fc253d525ddb620d959194f506c7ab6c18fa6ed", ASSEMBLY_WORKFLOW=selector.ASSEMBLY_WORKFLOW,
 ZIP_SHA="a767aefa58ed77017ebe594bcdb62d2a7f5197cb04f3a4dbca2fe8f69c5fc09b",
 TAR_SHA="d99b90d95978594368053b932c3fefa7662cbc609c49efad04ac25b563de0c2d",
 MAX_INPUT=selector.MAX_INPUT, ZIP_MEMBER=selector.ZIP_MEMBER)
TARGETS=(("watch-machine-authority","62348e7829c4f9225874a5921f05899199f0004c65bc7af25fc200b46d067925","WatchMomentOwner"),
         ("watch-machine-broker","46d73c8a49e04d338e4b82effd56cb6e5ee72549ea9472a30d43c2853df23f73","WatchMachineBrokerReplayActor"))
PINS=selector.Pins(b.SOURCE,b.SOURCE_TREE,b.FINAL_BLOB,b.ASSEMBLY_BLOB,b.FINAL_ID,"1",
                   b.ASSEMBLY_ID,"1",b.ARTIFACT_ID,b.ZIP_SHA,b.TAR_SHA,TARGETS)

from plan_empty_watch_bootstrap import EMPTY
from reserve_private_worker_names import NAMES


ARTIFACT = os.environ.get("DJC_OFFICIAL_BOOTSTRAP_TEST_ZIP")
PREFIX = f"/repos/{RELAY}"
BRANCH = f"{PREFIX}/branches/main"
APK = f"{PREFIX}/actions/artifacts/{b.ARTIFACT_ID}"
FINAL_RUN = f"{PREFIX}/actions/runs/{b.FINAL_ID}/attempts/1"
ASSEMBLY_RUN = f"{PREFIX}/actions/runs/{b.ASSEMBLY_ID}/attempts/1"


def run(rid,path):
    return {"id":int(rid),"run_attempt":1,"path":path,"head_branch":"main","head_sha":b.SOURCE,
            "event":"workflow_run","status":"completed","conclusion":"success","head_repository":{"id":RELAY_ID}}


BASE = {
    f"/repositories/{RELAY_ID}":{"id":RELAY_ID,"full_name":RELAY},
    BRANCH:{"protected":True,"commit":{"sha":b.SOURCE}},
    f"{PREFIX}/git/commits/{b.SOURCE}":{"sha":b.SOURCE,"tree":{"sha":b.SOURCE_TREE}},
    f"{PREFIX}/contents/{FINAL}?ref={b.SOURCE}":{"path":FINAL,"type":"file","sha":b.FINAL_BLOB},
    f"{PREFIX}/contents/{b.ASSEMBLY_WORKFLOW}?ref={b.SOURCE}":{
        "path":b.ASSEMBLY_WORKFLOW,"type":"file","sha":b.ASSEMBLY_BLOB},
    FINAL_RUN:run(b.FINAL_ID,FINAL),
    ASSEMBLY_RUN:run(b.ASSEMBLY_ID,b.ASSEMBLY_WORKFLOW),
    APK:{"id":int(b.ARTIFACT_ID),"name":"watch-machine-preparation-"+b.SOURCE,"digest":"sha256:"+b.ZIP_SHA,
         "expired":False,"workflow_run":{"id":int(b.ASSEMBLY_ID),"repository_id":RELAY_ID,
             "head_repository_id":RELAY_ID,"head_branch":"main","head_sha":b.SOURCE}},
}


def fake_metadata(rows, artifact=b"wrong"):
    def get(path,**opts):
        if path == APK+"/zip":
            assert opts == {"limit":b.MAX_INPUT}
            return artifact
        return canonical(rows[path])
    return get



class OfficialBootstrapTest(unittest.TestCase):
    def test_expired_or_stale_preparation_and_wrong_pins_fail(self):
        for key,delta in ((BRANCH,{"protected":False}),(BRANCH,{"commit":{"sha":"a"*40}}),
                          (FINAL_RUN,{"run_attempt":2}),(ASSEMBLY_RUN,{"path":FINAL}),
                          (APK,{"expired":True}),(APK,{"id":1}),(APK,{"digest":"sha256:"+"a"*64})):
            with self.subTest(key=key,delta=delta),self.assertRaises(Denied):
                rows=copy.deepcopy(BASE)
                rows[key].update(delta)
                mock=fake_metadata(rows)
                def reject_download(path,**kw):
                    assert path != APK+"/zip"
                    return mock(path,**kw)
                selector.verify_hosted_readback(reject_download,PINS)
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_PINNED_OFFICIAL_ZIP_REQUIRED"):
            selector.verify_hosted_readback(fake_metadata(BASE),PINS)

    @unittest.skipUnless(ARTIFACT,"optional genuine saved official archive")
    def test_historical_official_bytes_validation_and_no_combined_reuse(self):
        raw=Path(ARTIFACT).read_bytes()
        with ZipFile(BytesIO(raw)) as z:
            tar=z.read(b.ZIP_MEMBER)
        self.assertEqual(selector.verify_hosted_readback(fake_metadata(BASE,raw),PINS),tar)
        with self.assertRaises(Denied):
            selector.validate_official_bytes(raw[:-1]+bytes([raw[-1]^1]),PINS)
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_MODULE_PIN_MISMATCH"):
            selector.validate_official_bytes(raw,replace(PINS,modules=tuple(
                (r,"1"*64,c) for r,_,c in TARGETS)))
        with self.assertRaises(Denied):
            check_integrated_artifact(tar,{"source_sha":b.SOURCE,"final_run_id":b.FINAL_ID,
                 "final_run_attempt":"1","builder_run_id":b.ASSEMBLY_ID,"builder_run_attempt":"1"})

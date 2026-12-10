from dataclasses import replace
import unittest

from consume_watch_machine_production import Denied, canonical, digest
from plan_empty_watch_bootstrap import EMPTY, target_plan
from reserve_private_worker_names import NAMES, REF_FIELDS
from capture_empty_bootstrap_targets import EmptyReadFence, EmptyWorkerRead, capture_closed_targets


class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.account="a"*32
        self.ids=tuple(str(n)*32 for n in range(1,4))
        self.now=2000
        self.reads=[]
        self.fence=EmptyReadFence(digest(canonical(["DJC-WATCH-RESERVATION-ACCOUNT-V1",self.account])),
                                  "b"*64,"c"*64,"d"*64,"e"*64,1000,3000)
        self.states={i:EmptyWorkerRead({"id":i,"name":n,"deployed_on":None,
                 "subdomain":{"enabled":False,"previews_enabled":False},
                 "references":{r:[] for r in REF_FIELDS}},(),(),(),(),True)
                 for n,i in zip(NAMES,self.ids,strict=True)}

    def read(self,account,i,n):
        self.assertEqual((account,n),(self.account,NAMES[self.ids.index(i)]))
        self.reads.append(i)
        return self.states[i]

    def call(self,**kwargs):
        return capture_closed_targets(**(dict(account_id=self.account,worker_ids=self.ids,
           capture_fence=lambda:self.fence,read_exact=self.read,now_ms=lambda:self.now)|kwargs))

    def test_exact_capture_canonical(self):
        raw=self.call()
        target,workers=target_plan(raw)
        self.assertEqual(raw,canonical(target)+b"\n")
        self.assertEqual(self.reads,list(self.ids))
        self.assertEqual([x["closed"] for x in workers],[EMPTY]*3)

    def test_neither_missing_fence_nor_identical_principals_are_read_authority(self):
        for bad in (None, {}, replace(self.fence,writer_principal_sha256=self.fence.reader_principal_sha256),
                    replace(self.fence,account_scope_sha256="b"*64),replace(self.fence,expires_at_ms=self.now)):
            with self.subTest(bad=bad), self.assertRaises(Denied):
                self.call(capture_fence=lambda:bad)
        self.assertEqual(self.reads,[])

    def test_duplicate_identity_rejected_before_provider_read(self):
        with self.assertRaises(Denied):
            self.call(worker_ids=(self.ids[0],)*3)
        self.assertEqual(self.reads,[])

    def test_partial_or_existing_provider_resources_deny(self):
        target=self.ids[0]
        saved=self.states[target]
        for edit in (dict(complete=False),dict(versions=("x",)),dict(deployments=("x",)),
                     dict(namespaces=("x",)),dict(triggers=("x",))):
            self.states[target]=replace(saved,**edit)
            with self.subTest(edit=edit),self.assertRaises(Denied):
                self.call()

    def test_malformed_wrong_id_or_exposed_provider_shape_deny(self):
        target=self.ids[0]
        saved=self.states[target]
        for edit in (dict(id=self.ids[1]),dict(name=NAMES[1]),dict(deployed_on="exist"),
                     dict(subdomain=dict(enabled=False,previews_enabled=True)),dict(references={})):
            self.states[target]=replace(saved,worker=saved.worker|edit)
            with self.subTest(edit=edit),self.assertRaises(Denied):
                self.call()
        self.states[target]=replace(saved,worker={k:v for k,v in saved.worker.items() if k!="deployed_on"})
        with self.assertRaises(Denied):
            self.call()

    def test_fence_change_after_read_refuses_snapshot(self):
        def read(*args):
            row=self.read(*args)
            self.fence=replace(self.fence,exclusive_control_epoch_sha256="f"*64)
            return row
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_CAPTURE_FENCE_CHANGED"):
            self.call(read_exact=read)
        self.assertEqual(self.reads,[self.ids[0]])

import unittest
from io import BytesIO
from zipfile import ZipFile

import plan_empty_watch_bootstrap as subject
import test_consume_watch_machine_production as fixtures
from consume_watch_machine_production import Denied, ARTIFACT_MEMBER, canonical


class BootstrapPlanTests(unittest.TestCase):
    def setUp(self):
        fixture=fixtures.OfflineWorkflowFixture()
        fixture.setUp()
        self.now=fixture.now
        self.inventory=canonical(fixture.inventory())+b"\n"
        with ZipFile(BytesIO(fixture.responses["/repos/djconnect-music-dj/djconnect-api/actions/artifacts/30/zip"])) as archive:
            self.artifact=archive.read(ARTIFACT_MEMBER)
        self.targets={"schema_version":1,"kind":"watch_empty_metadata_readback_v1","account_scope_sha256":"a"*64,
            "no_routes_observation_sha256":"b"*64,
            "workers":[{"name":name,"worker_id":str(index)*32,"closed":dict(subject.EMPTY)}
                       for index,name in enumerate(subject.NAMES,1)]}

    def review(self,**changes):
        return subject.make_review(canonical(self.targets)+b"\n",
            **(dict(now=self.now,inventory_bytes=self.inventory,artifact_bytes=self.artifact)|changes))

    def test_exact_package_only_authority_then_broker_and_edge_untouched(self):
        row=self.review()
        self.assertEqual([r["name"] for r in row["stages"]],list(subject.NAMES[:2]))
        self.assertEqual(row["edge_remains_reserved_only"]["name"],subject.NAMES[-1])
        self.assertTrue(all(not r["binding_names"] and not r["routes"] and not r["previews"] and r["module_sha256"]
                           for r in row["stages"]))
        self.assertTrue(all(not enabled for enabled in row["prohibited_effects"].values()))
        self.assertFalse(row["execution_authorized"] or row["activation_allowed"])
        self.assertIsNone(row["owner_approval"])

    def test_real_shape_pending_no_actionable_approval_and_never_treat_unknown_as_empty(self):
        self.targets["no_routes_observation_sha256"]=None
        self.targets["workers"][0]["closed"]["versions"]=None
        row=self.review(inventory_bytes=None,artifact_bytes=None)
        self.assertIsNone(row["source"])
        self.assertIsNone(row["stages"][0]["module_sha256"])
        with self.assertRaisesRegex(Denied,"BOOTSTRAP_PROVIDER_READBACK_INCOMPLETE"):
            self.review()

    def test_bad_archive_wrong_source_or_expired_refused(self):
        for changed in ({"artifact_bytes":b"changed"},{"now":self.now+1001},{"artifact_bytes":None}):
            with self.subTest(changed=changed), self.assertRaises(Denied):
                self.review(**changed)

    def test_any_exposure_or_nonempty_version_and_worker_alias_fail(self):
        item=self.targets["workers"][0]
        for field,value in (("workers_dev",True),("previews",True),("routes",["added"]),
                            ("deployed",True),("versions",["unknown"]),("domains",["bad"])):
            item["closed"][field]=value
            with self.subTest(field=field), self.assertRaises(Denied):
                self.review()
            item["closed"][field]=subject.EMPTY[field]
        item["worker_id"]=self.targets["workers"][1]["worker_id"]
        with self.assertRaises(Denied):
            self.review()

    def test_unscoped_worker_rejected(self):
        self.targets["workers"][2]["name"]="serving-api"
        with self.assertRaises(Denied):
            self.review()

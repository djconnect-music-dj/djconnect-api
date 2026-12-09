"""Protected hosted receipt verification with synthetic REST/ZIP evidence only."""
from dataclasses import replace
from io import BytesIO
from unittest import TestCase
from zipfile import ZipFile

from verified_iphone_release import (
    RELEASE_ENVIRONMENT, REPOSITORY, REPOSITORY_ID, WORKFLOW_PATH, ReleaseRejected, canonical, sha256,
)
from verified_watch_moment_release import ApprovedWatchMomentCandidate, verify_watch_moment_hosted_release


class VerifiedWatchMomentReleaseTests(TestCase):
    def setUp(self):
        self.approved=ApprovedWatchMomentCandidate("f"*40,101,2,"74","a"*64,"b"*64,301)
        self.root=f"repos/{REPOSITORY}"
        self.artifact="ordinary-watch-moment-signed-distribution"
        self.row=dict(platform="watchos",bundle_id="dev.djconnect.ios.watch",team_id="ZEML4LPXH4",
                      signed_build="40588",distribution="development",apns_environment="sandbox",
                      schema_version=1,kind="ordinary_watch_moment_signed_distribution_v1",repository=REPOSITORY,
                      candidate_sha=self.approved.source,relay_source_sha=self.approved.source,
                      run_id="101",run_attempt="2",manifest_id="release-apple-internal-4.1.20-40588-iphone-watch-moment-attest",
                      artifact_id="74",artifact_sha256="a"*64,signed_artifact_sha256="c"*64,
                      signed_executable_sha256="d"*64,signed_provisioning_profile_sha256="b"*64,
                      aps_environment_entitlement="development",app_attest_environment_entitlement="development")
        self.run=dict(id=101,path=WORKFLOW_PATH,head_branch="main",event="workflow_dispatch",status="completed",
                      conclusion="success",repository={"id":REPOSITORY_ID},head_repository={"id":REPOSITORY_ID},
                      head_sha=self.approved.source,run_attempt=2)

    def verify(self, approved=None, meta_mutation=None, policy_mutation=None, branch="main"):
        policy={key:self.row[key] for key in ("platform","bundle_id","team_id","signed_build","distribution","apns_environment")}
        policy["protected_release_receipt_sha256"]=sha256(canonical(self.row))
        if policy_mutation: policy.update(policy_mutation)
        buffer=BytesIO()
        with ZipFile(buffer,"w") as archive:
            archive.writestr(f"{self.artifact}-101-2.json",canonical(dict(candidate_evidence=self.row,policy_projection=policy)))
        data=buffer.getvalue()
        meta=dict(id=301,name=self.artifact,expired=False,digest="sha256:"+sha256(data),size_in_bytes=len(data),
                  workflow_run=dict(id=101,head_sha=self.approved.source,repository_id=REPOSITORY_ID,
                                    head_repository_id=REPOSITORY_ID,head_branch="main"))
        if meta_mutation: meta.update(meta_mutation)
        base=f"{self.root}/environments/{RELEASE_ENVIRONMENT}"
        records={
            f"{self.root}/actions/runs/101":canonical(self.run),
            f"{self.root}/actions/runs/101/artifacts?per_page=100":canonical({"artifacts":[meta],"total_count":1}),
            f"{self.root}/actions/artifacts/301/zip":data,
            base:canonical({"name":RELEASE_ENVIRONMENT,"deployment_branch_policy":{"protected_branches":False,"custom_branch_policies":True}}),
            base+"/deployment-branch-policies":canonical({"total_count":1,"branch_policies":[{"name":branch,"type":"branch"}]}),
        }
        return verify_watch_moment_hosted_release(approved or self.approved, records.__getitem__)

    def test_exact_hosted_artifact_and_signed_realms(self):
        result=self.verify()
        self.assertEqual((result["platform"],result["signed_build"],result["apns_environment"]),("watchos","40588","sandbox"))
        for changes in ({"platform":"ios"},{"distribution":"testflight"},{"app_attest_environment_entitlement":"production"},
                        {"signed_provisioning_profile_sha256":"0"*64}):
            with self.subTest(changes=changes):
                original=self.row.copy()
                self.row.update(changes)
                with self.assertRaises(ReleaseRejected):
                    self.verify()
                self.row=original

    def test_wrong_approval_provenance_or_receipt_never_grants(self):
        for args in ({"approved":replace(self.approved,hosted_artifact_id=400)},
                     {"meta_mutation":{"digest":"sha256:"+"0"*64}},
                     {"policy_mutation":{"signed_build":"40589"}},{"branch":"feature"}):
            with self.subTest(args=args), self.assertRaises(ReleaseRejected):
                self.verify(**args)

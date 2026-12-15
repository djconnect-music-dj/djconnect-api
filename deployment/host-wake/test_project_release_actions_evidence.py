import io
import unittest
from time import time_ns
from dataclasses import replace
from zipfile import ZipFile

from project_release_actions_evidence import (CONTROLLER_BRANCH, CONTROLLER_PATH, MAC_WIDGET_PROFILES, SIGN_JOB, IndependentControllerProof,
                                              StableControllerPolicy, check_transport)
from verified_iphone_release import REPOSITORY, REPOSITORY_ID, TEAM, ReleaseRejected, canonical, sha256


class ProjectReleaseActionsEvidence(unittest.TestCase):
    def setUp(self):
        self.pin = StableControllerPolicy(123, "d" * 64, "e" * 40, "release-fixture")
        self.proof = IndependentControllerProof("a" * 40, "d" * 64, "e" * 40, 311, True)
        self.root = f"repos/{REPOSITORY}"
        self.run = f"{self.root}/actions/runs/79"
        self.env = f"{self.root}/environments/{self.pin.environment}"
        self.common = {"run_id": "79", "run_attempt": "2", "verifier_revision": self.pin.verifier_revision,
                       "workflow_head_sha": "a" * 40, "source_sha": "b" * 40}
        self.descriptor = {"schema_version": 1, "kind": "apple_project_push_release_v1",
                           "profile": "ios_internal", "platform": "ios", "source_sha": "b" * 40,
                           "bundle_id": "dev.djconnect.ios", "team_id": TEAM, "build": "8642091",
                           "signed_artifact_sha256": "1" * 64, "signed_executable_sha256": "2" * 64,
                           "artifact_format": "djconnect-signed-app-tree-v1", "distribution": "development",
                           "apns_environment": "sandbox", "app_attest_environment": "development",
                           "app_attest_signing_shape": "development", "roles": ["ask_dj", "moments"],
                           "expires_at_ms": time_ns() // 1_000_000 + 60_000}
        self.roles = {"kind": "project_push_role_evidence_v1", **self.common}
        self.report = {"kind": "project_push_redacted_verification_v1", **self.common, "verifier_job_id": "311",
                       "role_evidence_artifact_id": "421"}
        metadata = {"id": 79, "head_sha": "a" * 40, "repository_id": REPOSITORY_ID,
                    "head_repository_id": REPOSITORY_ID, "head_branch": CONTROLLER_BRANCH}
        self.index = f"{self.run}/artifacts?per_page=100"
        self.jobs = f"{self.run}/attempts/2/jobs?per_page=100"
        self.provider = {
            self.run: {"id": 79, "run_attempt": 2, "path": CONTROLLER_PATH, "workflow_id": 123,
                       "head_branch": CONTROLLER_BRANCH, "event": "workflow_dispatch", "status": "completed",
                       "conclusion": "success", "head_sha": "a" * 40, "repository": {"id": REPOSITORY_ID},
                       "head_repository": {"id": REPOSITORY_ID}},
            self.env: {"name": self.pin.environment,
                       "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
            f"{self.env}/deployment-branch-policies": {"total_count": 1, "branch_policies": [
                {"name": CONTROLLER_BRANCH, "type": "branch"}]},
            self.jobs: {"total_count": 1, "jobs": [{"id": 311, "name": SIGN_JOB, "run_id": 79, "head_sha": "a" * 40,
                                                   "status": "completed", "conclusion": "success"}]},
            self.index: {"total_count": 2, "artifacts": [
                {"id": 421, "name": "project-push-role-evidence-79-2", "expired": False, "workflow_run": metadata},
                {"id": 423, "name": "project-push-verification-79-2", "expired": False, "workflow_run": metadata}]},
        }
        self.requests = []
        self.package()

    def package(self, *, update=None, extra_descriptors=()):
        def pack(entry, document):
            buffer = io.BytesIO()
            with ZipFile(buffer, "w") as archive:
                archive.writestr(entry["name"] + ".json", canonical(document))
            body = buffer.getvalue()
            self.provider[f"{self.root}/actions/artifacts/{entry['id']}/zip"] = body
            entry.update(digest="sha256:" + sha256(body), size_in_bytes=len(body))
        roles, report = self.provider[self.index]["artifacts"]
        string = canonical(self.descriptor).decode("ascii")
        self.roles["descriptors"] = sorted([string] + [canonical(d).decode("ascii") for d in extra_descriptors])
        pack(roles, self.roles)
        self.report.update(role_evidence_artifact_digest=roles["digest"], descriptor_digests=sorted(sha256(d.encode("ascii")) for d in self.roles["descriptors"]))
        pack(report, self.report | (update or {}))

    def read(self, path):
        self.requests.append(path)
        doc = self.provider[path]
        return doc if isinstance(doc, bytes) else canonical(doc)

    def verify(self, run, attempt, controller_head, job):
        self.assertEqual((run, attempt, controller_head, job), (79, 2, "a" * 40, 311))
        return self.proof

    def test_exact_attempt_reads_only_redacted_artifacts(self):
        self.assertEqual(check_transport(self.read, 79, 2, self.pin, self.verify),
                         (423, 421, (canonical(self.descriptor).decode("ascii"),)))
        self.assertEqual(self.requests.count(self.run), 2)
        self.assertEqual(sum(name.endswith("/zip") for name in self.requests), 2)

    def test_missing_trusted_port_rejected_before_provider_calls(self):
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, self.pin)
        self.assertEqual(self.requests, [])

    def test_caller_or_exclusive_writer_mismatch_stops_before_artifacts(self):
        for alteration in ({"controller_head_sha": "b" * 40}, {"workflow_content_sha256": "f" * 64},
                           {"verifier_revision": "f" * 40}, {"sole_writer_job_id": 312},
                           {"no_untrusted_execution_at_output": False}):
            with self.subTest(alteration=alteration):
                self.requests.clear()
                changed = replace(self.proof, **alteration)
                with self.assertRaisesRegex(ReleaseRejected, "unverified_exclusive_output_authority"):
                    check_transport(self.read, 79, 2, self.pin, lambda *_: changed)
                self.assertNotIn(self.index, self.requests)

    def test_nonexclusive_run_cannot_substitute_report(self):
        jobs = self.provider[self.jobs]
        jobs["jobs"].append(jobs["jobs"][0] | {"id": 999})
        jobs["total_count"] = 2
        with self.assertRaisesRegex(ReleaseRejected, "nonexclusive_project_release_jobs"):
            check_transport(self.read, 79, 2, self.pin, self.verify)
        self.assertNotIn(self.index, self.requests)

    def test_artifact_or_source_mismatch_fails(self):
        for fields in ({"role_evidence_artifact_id": "423"}, {"source_sha": "f" * 40}, {"verifier_job_id": "999"},
                       {"descriptor_digests": ["a" * 64]}, {"run_attempt": "1"}):
            self.package(update=fields)
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, self.pin, self.verify)

    def test_role_outside_first_supported_profile_fails(self):
        self.descriptor["roles"] = ["live_activity"]
        self.package()
        with self.assertRaisesRegex(ReleaseRejected, "unsupported_project_release_projection"):
            check_transport(self.read, 79, 2, self.pin, self.verify)


    def test_activitykit_scope_requires_both_protected_review_and_exact_signed_mobile_host_role(self):
        scoped = self.descriptor | {
            "activitykit_playback_update_scope": "private_existing_activity_playback_v1",
            "roles": ["ask_dj", "live_activity", "moments"],
        }
        self.descriptor = scoped
        self.package()
        exact = replace(self.pin, private_activity_playback_reviewed=True)
        proof = replace(self.proof, private_activity_playback_reviewed=True)
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, self.pin, self.verify)
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, exact, self.verify)
        self.assertEqual(len(check_transport(self.read, 79, 2, exact, lambda *_: proof)[2]), 1)
        for changes in ({"activitykit_playback_update_scope": "neutral_existing_activity_v1"},
                        {"roles": ["ask_dj", "moments"]}, {"roles": ["live_activity"]},
                        {"roles": ["live_activity_start"]}, {"apns_environment": "production"},
                        {"profile": "macos_internal", "platform": "macos"}):
            self.descriptor = scoped | changes
            self.package()
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, exact, lambda *_: proof)
        self.descriptor = scoped
        legacy_ipad = scoped | {"platform": "ipados", "roles": ["ask_dj", "moments"]}
        del legacy_ipad["activitykit_playback_update_scope"]
        self.package(extra_descriptors=(legacy_ipad,))
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, exact, lambda *_: proof)

    def test_run_changes_after_artifact_read_fails(self):
        def read(path):
            result = self.read(path)
            if path.endswith("/zip"):
                self.provider[self.run]["run_attempt"] = 3
            return result
        with self.assertRaisesRegex(ReleaseRejected, "project_release_attempt_changed"):
            check_transport(read, 79, 2, self.pin, self.verify)


    def mac(self, *, build="9854321", **changes):
        return self.descriptor | {"profile": "macos_internal", "platform": "macos", "bundle_id": "dev.djconnect.mac",
                                  "app_attest_environment": "production",
                                  "app_attest_signing_shape": "mac_cdhash_no_environment", "build": build} | changes

    def test_internal_mac_two_unseen_builds_same_pinned_bridge_no_manifest_or_hardware(self):
        for run_id, build, digest in [(79, "9854321", "7" * 64), (80, "6732011", "8" * 64)]:
            if run_id != 79:
                for path in (self.run, self.jobs, self.index):
                    self.provider[path.replace("/79", "/80")] = self.provider.pop(path)
                self.run, self.jobs, self.index = [path.replace("/79", "/80") for path in (self.run, self.jobs, self.index)]
                self.provider[self.run]["id"] = run_id
                self.provider[self.jobs]["jobs"][0]["run_id"] = run_id
                self.provider[self.jobs]["jobs"][0]["id"] = 312
                for entry in self.provider[self.index]["artifacts"]:
                    entry["name"] = entry["name"].replace("-79-", "-80-")
                    entry["workflow_run"]["id"] = run_id
                    entry["id"] += 10
                self.roles["run_id"] = self.report["run_id"] = str(run_id)
                self.report.update(verifier_job_id="312", role_evidence_artifact_id="431")
            self.descriptor = self.mac(build=build, signed_artifact_sha256=digest)
            self.package()
            def verified(received_run, attempt, controller_head, job_id):
                self.assertEqual((received_run, attempt, controller_head), (run_id, 2, "a" * 40))
                return replace(self.proof, sole_writer_job_id=job_id)
            self.assertEqual(check_transport(self.read, run_id, 2, self.pin, verified)[2],
                             (canonical(self.descriptor).decode("ascii"),))

    def test_mac_role_distribution_realms_key_and_job_rejected(self):
        base = self.mac()
        for field in ({"apns_environment": "production"}, {"app_attest_environment": "development"},
                      {"app_attest_signing_shape": "production"}, {"distribution": "developer_id"},
                      {"roles": ["widgetkit"]}, {"device": "macmini"}, {"manifest_id": "fixed"},
                      {"release_key": "caller-supplied"}, {"team_id": "AAAAABBBBB"},
                      {"source_sha": "f" * 40}, {"signed_executable_sha256": "not-a-proof"}):
            self.descriptor = base | field
            self.package()
            with self.assertRaisesRegex(ReleaseRejected, "unsupported_project_release_projection"):
                check_transport(self.read, 79, 2, self.pin, self.verify)
        self.descriptor = base
        self.package()
        for change in ({"verifier_revision": "f" * 40}, {"sole_writer_job_id": 999}):
            with self.assertRaisesRegex(ReleaseRejected, "unverified_exclusive_output_authority"):
                check_transport(self.read, 79, 2, self.pin, lambda *_: replace(self.proof, **change))

    def test_mac_widget_requires_protected_host_extension_pair_and_mixed_realms(self):
        pin = replace(self.pin, profiles=MAC_WIDGET_PROFILES)
        def proof(*_):
            return replace(self.proof, profiles=pin.profiles)
        base = self.mac()
        for build in ("8392567", "8775143"):
            host = base | {"build": build}
            widget = host | {"profile": "macos_widget_internal", "roles": ["widgetkit"],
                             "extension_bundle_id": "dev.djconnect.mac.track-insight-widget",
                             "extension_executable_sha256": "6" * 64}
            self.descriptor = host
            self.package(extra_descriptors=(widget,))
            self.assertEqual(len(check_transport(self.read, 79, 2, pin, proof)[2]), 2)
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, self.pin, self.verify)
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, pin, self.verify)
            for update in ({"apns_environment": "production"}, {"app_attest_environment": "development"},
                           {"extension_bundle_id": "dev.djconnect.ios.track-insight-widget"},
                           {"signed_executable_sha256": "9" * 64}, {"signed_artifact_sha256": "9" * 64},
                           {"extension_executable_sha256": host["signed_executable_sha256"]},
                           {"roles": ["ask_dj"]}, {"build": "9900221"}, {"device": "macmini"}):
                with self.subTest(update=update):
                    self.package(extra_descriptors=(widget | update,))
                    with self.assertRaises(ReleaseRejected):
                        check_transport(self.read, 79, 2, pin, proof)
            self.package()
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, pin, proof)
            self.descriptor = widget
            self.package()
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, pin, proof)

    def test_ipad_same_family_allowed_but_not_mac_or_different_binary(self):
        phone = self.descriptor
        ipad = phone | {"platform": "ipados"}
        self.package(extra_descriptors=(ipad,))
        self.assertEqual(len(check_transport(self.read, 79, 2, self.pin, self.verify)[2]), 2)
        for spouse in (ipad | {"signed_executable_sha256": "9" * 64}, self.mac()):
            self.package(extra_descriptors=(spouse,))
            with self.assertRaisesRegex(ReleaseRejected, "mixed_project_release_family"):
                check_transport(self.read, 79, 2, self.pin, self.verify)

    def _testflight(self, **changes):
        return self.descriptor | {"profile": "ios_testflight", "distribution": "testflight", "artifact_format": "sha256-ipa-v1",
                                  "apns_environment": "production", "app_attest_environment": "production",
                                  "app_attest_signing_shape": "production"} | changes

    @staticmethod
    def widget(host, **changes):
        return host | {"profile": "ios_widget_testflight", "roles": ["widgetkit"],
                       "extension_bundle_id": "dev.djconnect.ios.track-insight-widget",
                       "extension_executable_sha256": "3" * 64} | changes

    def test_mobile_internal_widget_requires_reviewed_exact_host_pair(self):
        pin = replace(self.pin, profiles=("ios_internal", "ios_widget_internal"))
        def verify(*args):
            return replace(self.verify(*args), profiles=pin.profiles)
        for build in ("7800019", "8800031"):
            self.descriptor = self.descriptor | {"build": build, "platform": "ios"}
            ipad = self.descriptor | {"platform": "ipados"}
            widget = self.widget(self.descriptor, profile="ios_widget_internal")
            ipad_widget = widget | {"platform": "ipados"}
            self.package(extra_descriptors=(ipad, widget, ipad_widget))
            self.assertEqual(len(check_transport(self.read, 79, 2, pin, verify)[2]), 4)
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, self.pin, self.verify)
            for extra in ((), (ipad, widget), (widget | {"app_attest_environment": "production"},),
                          (widget | {"apns_environment": "production"},), (widget | {"roles": ["moments"]},),
                          (widget | {"signed_executable_sha256": "9"*64},),
                          (ipad, widget, ipad_widget | {"extension_executable_sha256": "8"*64})):
                self.package(extra_descriptors=extra)
                with self.assertRaises(ReleaseRejected):
                    check_transport(self.read, 79, 2, pin, verify)

    def test_internal_watch_stack_requires_own_review_and_one_signed_companion_tree(self):
        pin = replace(self.pin, profiles=("ios_internal", "ios_widget_internal", "watch_widget_internal"))

        def verify(*args):
            return replace(self.verify(*args), profiles=pin.profiles)

        for build in ("7800019", "8800031"):
            self.descriptor = host = self.descriptor | {"build": build, "platform": "ios"}
            widget = self.widget(host, profile="ios_widget_internal")
            stack = self._watch_stack(host, profile="watch_widget_internal")
            ipad = host | {"platform": "ipados"}
            for extra in ((widget, stack), (widget, stack, ipad, widget | {"platform": "ipados"})):
                self.package(extra_descriptors=extra)
                self.assertIn(canonical(stack).decode("ascii"), check_transport(self.read, 79, 2, pin, verify)[2])
                with self.assertRaises(ReleaseRejected):
                    check_transport(self.read, 79, 2, pin, self.verify)
            for extra in ((widget,), (stack,), (widget, self._watch_stack(host))):
                self.package(extra_descriptors=extra)
                with self.assertRaises(ReleaseRejected):
                    check_transport(self.read, 79, 2, pin, verify)
            for change in ({"apns_environment": "production"}, {"app_attest_environment": "production"},
                           {"app_attest_signing_shape": "production"}, {"roles": ["watch_moments"]},
                           {"signed_artifact_sha256": "9"*64}, {"build": "7411099"},
                           {"extension_executable_sha256": widget["extension_executable_sha256"]},
                           {"signed_executable_sha256": host["signed_executable_sha256"]},
                           {"extension_bundle_id": widget["extension_bundle_id"]}):
                self.package(extra_descriptors=(widget, stack | change))
                with self.subTest(changed=change), self.assertRaises(ReleaseRejected):
                    check_transport(self.read, 79, 2, pin, verify)
            self.descriptor = ipad
            self.package(extra_descriptors=(widget | {"platform": "ipados"}, stack))
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, pin, verify)

    def _testflight_pin(self):
        return replace(self.pin, profiles=("ios_testflight", "ios_widget_testflight"))

    def _testflight_verify(self, *coordinates):
        return replace(self.verify(*coordinates), profiles=self._testflight_pin().profiles)

    def test_testflight_unseen_builds_two_role_profiles_with_exact_parent_per_platform(self):
        for build, signed_ipa in [("7991231", "5" * 64), ("8323312", "6" * 64)]:
            self.descriptor = self._testflight(build=build, signed_artifact_sha256=signed_ipa)
            ipad = self.descriptor | {"platform": "ipados"}
            self.package(extra_descriptors=(ipad, self.widget(self.descriptor), self.widget(ipad)))
            self.assertEqual(len(check_transport(self.read, 79, 2, self._testflight_pin(), self._testflight_verify)[2]), 4)
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, self.pin, self.verify)

    def test_testflight_alert_host_may_stand_alone_no_activity_or_device_mask_inference(self):
        self.descriptor = self._testflight()
        self.package()
        self.assertEqual(len(check_transport(self.read, 79, 2, self._testflight_pin(), self._testflight_verify)[2]), 1)
        self.descriptor["roles"] = ["ask_dj", "live_activity", "moments"]
        self.package()
        with self.assertRaisesRegex(ReleaseRejected, "unsupported_project_release_projection"):
            check_transport(self.read, 79, 2, self._testflight_pin(), self._testflight_verify)

    def test_widget_requires_exact_testflight_host_binary_and_separate_extension(self):
        host = self._testflight()
        for profile in ({"apns_environment": "sandbox"}, {"app_attest_environment": "development"},
                        {"roles": ["moments", "widgetkit"]}, {"platform": "watchos", "profile": "watch_widget_testflight"},
                        {"extension_bundle_id": "dev.djconnect.ios.watch.complications"},
                        {"extension_executable_sha256": host["signed_executable_sha256"]},
                        {"platform": "ipados"}, {"signed_artifact_sha256": "9" * 64},
                        {"signed_executable_sha256": "9" * 64}, {"build": "7411099"}):
            self.descriptor = host
            self.package(extra_descriptors=(self.widget(host, **profile),))
            with self.subTest(altered=profile):
                with self.assertRaises(ReleaseRejected):
                    check_transport(self.read, 79, 2, self._testflight_pin(), self._testflight_verify)
        self.descriptor = self.widget(host)
        self.package()
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, self._testflight_pin(), self._testflight_verify)

    def test_internal_authority_cannot_verify_production_release_lane(self):
        self.descriptor = self._testflight()
        self.package()
        with self.assertRaisesRegex(ReleaseRejected, "unverified_exclusive_output_authority"):
            check_transport(self.read, 79, 2, self._testflight_pin(), self.verify)
        self.assertNotIn(self.index, self.requests)

    @staticmethod
    def _watch_stack(host, **updates):
        return host | {"profile": "watch_widget_testflight", "platform": "watchos", "bundle_id": "dev.djconnect.ios.watch",
                       "signed_executable_sha256": "7" * 64, "roles": ["watch_smart_stack"],
                       "extension_bundle_id": "dev.djconnect.ios.watch.complications",
                       "extension_executable_sha256": "8" * 64} | updates

    @staticmethod
    def _watch_moments(host, **updates):
        return host | {"profile": "watch_moments_testflight", "platform": "watchos", "bundle_id": "dev.djconnect.ios.watch",
                       "signed_executable_sha256": "7" * 64, "roles": ["watch_moments"],
                       "signed_capability": "watch_moment_app_attest_v1",
                       "signed_app_attest_environment_marker": "production"} | updates

    def _watch_pin(self):
        return replace(self._testflight_pin(), profiles=("ios_testflight", "ios_widget_testflight", "watch_widget_testflight"))

    def _watch_verify(self, *coordinates):
        return replace(self.verify(*coordinates), profiles=self._watch_pin().profiles)

    def test_watch_stack_same_ipa_with_independent_host_and_extension_on_unseen_builds(self):
        for build in ("5258931", "6173931"):
            self.descriptor = self._testflight(build=build)
            ipad = self.descriptor | {"platform": "ipados"}
            stack = self._watch_stack(self.descriptor)
            self.package(extra_descriptors=(ipad, self.widget(self.descriptor), self.widget(ipad), stack))
            roles = check_transport(self.read, 79, 2, self._watch_pin(), self._watch_verify)[2]
            self.assertEqual(len(roles), 5)
            self.assertIn(canonical(stack).decode("ascii"), roles)
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, self._testflight_pin(), self._testflight_verify)

    def test_watch_stack_rejects_cross_role_realm_package_and_binary(self):
        host = self._testflight()
        self.descriptor = host
        for changes in ({"apns_environment": "sandbox"}, {"app_attest_environment": "development"},
                        {"app_attest_signing_shape": "development"}, {"roles": ["watch_moments", "watch_smart_stack"]},
                        {"roles": ["widgetkit"]}, {"build": "7411099"}, {"signed_artifact_sha256": "9" * 64},
                        {"team_id": "AAAAABBBBB"}, {"bundle_id": "dev.djconnect.ios"},
                        {"signed_executable_sha256": host["signed_executable_sha256"]},
                        {"extension_executable_sha256": "7" * 64}):
            self.package(extra_descriptors=(self._watch_stack(host, **changes),))
            with self.subTest(altered=changes):
                with self.assertRaises(ReleaseRejected):
                    check_transport(self.read, 79, 2, self._watch_pin(), self._watch_verify)
        self.descriptor = host | {"platform": "ipados"}
        self.package(extra_descriptors=(self._watch_stack(host),))
        with self.assertRaisesRegex(ReleaseRejected, "unbound_watch_smart_stack_companion"):
            check_transport(self.read, 79, 2, self._watch_pin(), self._watch_verify)

    def test_watch_internal_requires_separate_controller_scope_and_development_marker(self):
        from project_release_actions_evidence import INTERNAL_NATIVE_WATCH_PROFILES, validate_watch_moments_projection

        valid = self._watch_moments(self.descriptor, profile="watch_moments_internal",
                                    signed_app_attest_environment_marker="development")
        pin = replace(self.pin, profiles=INTERNAL_NATIVE_WATCH_PROFILES)
        verifier = lambda *coords: replace(self.verify(*coords), profiles=INTERNAL_NATIVE_WATCH_PROFILES)
        self.descriptor = valid
        self.package()
        raw = canonical(valid).decode("ascii")
        self.assertEqual(check_transport(self.read, 79, 2, pin, verifier)[2], (raw,))
        with self.assertRaises(ReleaseRejected):
            validate_watch_moments_projection(raw, valid["source_sha"])
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, pin, self.verify)
        for changes in ({"apns_environment": "production"}, {"app_attest_environment": "production"},
                        {"signed_app_attest_environment_marker": "production"}, {"roles": ["watch_smart_stack"]},
                        {"artifact_format": "sha256-ipa-v1"}, {"profile": "watch_moments_testflight"}):
            self.descriptor = valid | changes
            self.package()
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, pin, verifier)

    def test_paired_watch_proves_moments_and_smart_stack_independently(self):
        from project_release_actions_evidence import INTERNAL_PAIRED_WATCH_PROFILES, INTERNAL_WATCH_STACK_PROFILES

        pin = replace(self.pin, profiles=INTERNAL_PAIRED_WATCH_PROFILES)
        def verify(*coordinates):
            return replace(self.verify(*coordinates), profiles=pin.profiles)

        self.descriptor = host = self.descriptor | {"platform": "ios", "build": "9170932"}
        widget = self.widget(host, profile="ios_widget_internal")
        stack = self._watch_stack(host, profile="watch_widget_internal")
        moment = self._watch_moments(host, profile="watch_moments_internal",
                                     signed_app_attest_environment_marker="development",
                                     signed_artifact_sha256="9" * 64)
        self.package(extra_descriptors=(widget, stack, moment))
        self.assertIn(canonical(moment).decode("ascii"), check_transport(self.read, 79, 2, pin, verify)[2])
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, pin, self.verify)
        stack_pin = replace(pin, profiles=INTERNAL_WATCH_STACK_PROFILES)
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, stack_pin, lambda *args: replace(verify(*args), profiles=stack_pin.profiles))
        for changes in ({"signed_executable_sha256": "6" * 64}, {"build": "9170933"},
                        {"expires_at_ms": moment["expires_at_ms"] + 1}, {"roles": ["watch_smart_stack"]},
                        {"signed_artifact_sha256": stack["signed_artifact_sha256"]},
                        {"signed_app_attest_environment_marker": "production"}):
            self.package(extra_descriptors=(widget, stack, moment | changes))
            with self.subTest(changes=changes), self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, pin, verify)
        ipad_host = host | {"platform": "ipados"}
        ipad_widget = widget | {"platform": "ipados"}
        self.package(extra_descriptors=(widget, stack, moment, ipad_host, ipad_widget))
        with self.assertRaises(ReleaseRejected):
            check_transport(self.read, 79, 2, pin, verify)
        for incomplete in ((widget, stack), (widget, moment), (stack, moment)):
            self.package(extra_descriptors=incomplete)
            with self.assertRaises(ReleaseRejected):
                check_transport(self.read, 79, 2, pin, verify)

    def test_watch_moments_exact_sealed_evidence_only_with_distinct_authority(self):
        from project_release_actions_evidence import TESTFLIGHT_NATIVE_WATCH_PROFILES

        host = self._testflight(build="9124925")
        self.descriptor = self._watch_moments(host)
        self.package()
        pin = replace(self._testflight_pin(), profiles=TESTFLIGHT_NATIVE_WATCH_PROFILES)
        verifier = lambda *coords: replace(self.verify(*coords), profiles=TESTFLIGHT_NATIVE_WATCH_PROFILES)
        self.assertEqual(check_transport(self.read, 79, 2, pin, verifier)[2],
                         (canonical(self.descriptor).decode("ascii"),))
        with self.assertRaisesRegex(ReleaseRejected, "unverified_exclusive_output_authority"):
            check_transport(self.read, 79, 2, pin, self._watch_verify)
        self.package(extra_descriptors=(self._watch_stack(host),))
        with self.assertRaisesRegex(ReleaseRejected, "invalid_project_release_descriptors"):
            check_transport(self.read, 79, 2, pin, verifier)
        self.descriptor = self._watch_moments(host, signed_capability="not-proven")
        self.package()
        with self.assertRaisesRegex(ReleaseRejected, "unproven_watch_native_moments_projection"):
            check_transport(self.read, 79, 2, pin, verifier)

    def test_watch_moments_projection_cannot_enter_smart_stack_transport(self):
        from project_release_actions_evidence import validate_watch_moments_projection
        host = self._testflight(build="9124925")
        moment = self._watch_moments(host)
        raw = canonical(moment)
        self.assertEqual(validate_watch_moments_projection(raw.decode("ascii"), host["source_sha"]), sha256(raw))
        self.descriptor = host
        self.package(extra_descriptors=(moment,))
        with self.assertRaisesRegex(ReleaseRejected, "unsupported_project_release_projection"):
            check_transport(self.read, 79, 2, self._watch_pin(), self._watch_verify)
        for changes in ({"roles": ["watch_smart_stack"]}, {"signed_capability": "different"},
                        {"signed_app_attest_environment_marker": "development"}, {"apns_environment": "sandbox"},
                        {"app_attest_environment": "development"}, {"bundle_id": "dev.djconnect.ios"},
                        {"extension_bundle_id": "dev.djconnect.ios.watch.complications"}):
            with self.assertRaises(ReleaseRejected):
                validate_watch_moments_projection(canonical(moment | changes).decode("ascii"), host["source_sha"])
        with self.assertRaises(ReleaseRejected):
            validate_watch_moments_projection(canonical(self._watch_stack(host)).decode("ascii"), host["source_sha"])

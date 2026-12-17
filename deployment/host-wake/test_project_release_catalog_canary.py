import os
import unittest
from dataclasses import asdict, replace

from project_release_catalog_canary import load_approved_policy, verify_attempt
import test_project_release_catalog_writer as writer_fixture
import test_project_release_controller_authority as controller_fixture
from project_release_actions_evidence import INTERNAL_NATIVE_WATCH_PROFILES, INTERNAL_WATCH_STACK_PROFILES, TESTFLIGHT_NATIVE_WATCH_PROFILES
from project_release_catalog_writer import ApprovedProjectReleaseIntake
from verified_iphone_release import ReleaseRejected, canonical, sha256


class ProjectCatalogCanaryTests(unittest.TestCase):
    def setUp(self):
        fixture = writer_fixture.ProjectReleaseCatalogWriter()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.policy = canonical(asdict(fixture.approved))

    def test_exact_pinned_policy(self):
        self.assertEqual(load_approved_policy(self.policy, sha256(self.policy)), self.fixture.approved)
        with self.assertRaises(ReleaseRejected):
            load_approved_policy(self.policy + b" ", sha256(self.policy))

    def test_wrong_attempt_denied_before_d1(self):
        with self.assertRaises(ReleaseRejected):
            verify_attempt(self.fixture.approved, 79, 1, read=self.fixture.fixture.read)

    @unittest.skipUnless(os.environ.get("DJC_TEST_LOCAL_D1") == "1", "requires local Workerd")
    def test_actual_d1_mac_host_and_widget(self):
        result = verify_attempt(self.fixture.approved, 79, 2, read=self.fixture.fixture.read)
        self.assertEqual(len(result), 2)

    @unittest.skipUnless(os.environ.get("DJC_TEST_LOCAL_D1") == "1", "requires local Workerd")
    def test_mobile_host_widget_and_independent_watch_roles(self):
        controller = controller_fixture.ProjectReleaseControllerAuthority()
        controller.setUp()
        fixture = controller.fixture
        internal = fixture.descriptor | {"platform": "ios"}
        tablet = internal | {"platform": "ipados"}
        host = fixture._testflight()
        ipad = host | {"platform": "ipados"}
        for release, primary, companions in (
            (replace(fixture.pin, profiles=INTERNAL_WATCH_STACK_PROFILES), internal,
             (tablet, fixture.widget(internal, profile="ios_widget_internal"),
              fixture.widget(tablet, profile="ios_widget_internal"),
              fixture._watch_stack(internal, profile="watch_widget_internal"))),
            (fixture._watch_pin(), host, (ipad, fixture.widget(host), fixture.widget(ipad), fixture._watch_stack(host))),
            (replace(fixture.pin, profiles=INTERNAL_NATIVE_WATCH_PROFILES),
             fixture._watch_moments(internal, profile="watch_moments_internal",
                                    signed_app_attest_environment_marker="development"), ()),
            (replace(fixture.pin, profiles=TESTFLIGHT_NATIVE_WATCH_PROFILES), fixture._watch_moments(host), ()),
        ):
            with self.subTest(profiles=release.profiles):
                fixture.descriptor = primary
                fixture.package(extra_descriptors=companions)
                approved = ApprovedProjectReleaseIntake(replace(controller.approved, release_policy=release), "9" * 64)
                result = verify_attempt(approved, 79, 2, read=fixture.read)
                self.assertEqual(len(result), 1 + len(companions))

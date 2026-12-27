"""Negative admission tests for offline preparation; no runtime/deployment proof."""
import copy
import importlib.util
import json
import re
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

# Reuse the existing mandatory Python qualification entrypoint.
from scripts.test_canonical_workflow_pin_reset import CanonicalPinResetTests
from scripts.test_native_widget_source_delta import NativeWidgetSourceDeltaTests

spec = importlib.util.spec_from_file_location('plan_validator', Path(__file__).with_name('validate_rendezvous_deployment_plan.py'))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


FILES = (".github/workflows/deploy-api-worker.yml", ".github/workflows/api-worker-post-deployment-smoke.yml")

class APIOrgReleaseIdentityTests(unittest.TestCase):
    def test_only_exact_org_identity_selects_org_manifest(self):
        for name in FILES:
            text = (v.ROOT / name).read_text()
            match = re.search(r'(?ms)^          test "\$GITHUB_REPOSITORY_ID" = 1275206655\n(          case "\$GITHUB_REPOSITORY" in\n.*?          esac)', text)
            self.assertIsNotNone(match, name)
            script = 'set -eu\n' + match.group(0) + '\nprintf "%s" "$manifest_file"\n'
            for repo, ident, accepted in (("djconnect-music-dj/djconnect-api", "1275206655", True), ("pcvantol/djconnect-api", "1275206655", False), ("djconnect-music-dj/djconnect-api", "1", False), ("other/djconnect-api", "1275206655", False)):
                with self.subTest(file=name, repo=repo, id=ident):
                    result = subprocess.run(["bash", "-c", script], env={"GITHUB_REPOSITORY": repo, "GITHUB_REPOSITORY_ID": ident}, capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, accepted)
                    if accepted:
                        self.assertEqual(result.stdout, "PLATFORM_4_0_API_ORG_OPERATIONAL_MANIFEST.json")


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((v.ROOT / 'docs/rendezvous/deployment-preparation-v1.json').read_text())

    def rejects(self, plan):
        with self.assertRaises((ValueError, OSError, subprocess.SubprocessError)):
            v.validate(plan)

    def test_api_41_workflow_delta_rejects_modified_source(self):
        name = '.github/workflows/ci-cd.yml'
        original = (v.ROOT / name).read_bytes()
        previous = v.api_41_previous_workflow(name)
        self.assertIn(b'2a1c6fd2841b08630aee01402850f56840b50f70', previous)
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'workflow.yml'
            candidate.write_bytes(original + b'\n# tampered\n')
            safe_path = v.safe_path
            with patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                with self.assertRaises(ValueError):
                    v.api_41_previous_workflow(name)

    def test_api_41_version_sources_reject_tampering(self):
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'modified'
            for name in v.API_41_VERSION_SOURCES:
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_api_41_manifest_refresh_reconstructs_and_rejects_tampering(self):
        delta = v.api_41_manifest_delta()
        original_safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'manifest.json'
            for name, change in delta['manifest_changes'].items():
                raw = v.native_before_bytes(name)
                previous = v.api_41_previous_manifest(name, raw)
                self.assertEqual(v.digest(previous), change['before'])
                for item in change['replacements']:
                    active = next((entry['after'] for entry in v.canonical_pin_delta()['manifest_changes'][name]['replacements'] if entry['input'] == item['input']), item['after'])
                    modified = raw.replace(active.encode(), b'"tampered": "invalid"', 1)
                    self.assertNotEqual(modified, raw)
                    candidate.write_bytes(modified)
                    with self.subTest(manifest=name, source=item['input']), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else original_safe_path(path)):
                        with self.assertRaises(ValueError):
                            v.api_41_previous_manifest(name, candidate.read_bytes())

    def test_valid_is_always_blocked_not_authorized(self):
        out = v.validate(self.plan)
        self.assertEqual(out['status'], v.SUCCESS)
        self.assertIs(out['activation_allowed'], False)
        self.assertEqual(out['open_gate_count'], 22)

    def test_wrangler_refresh_retains_historical_bytes_and_rejects_tampering(self):
        delta = v.wrangler_4164_delta()
        for name, change in {**delta['changes'], **delta['reference_changes']}.items():
            with self.subTest(source=name):
                self.assertEqual(v.digest(v.wrangler_4164_previous_bytes(name)), change['before'])
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            modified = Path(directory) / 'modified'
            for name in (v.WRANGLER_4164_DELTA_PATH, v.WRANGLER_4164_PREVIOUS_PROVENANCE,
                         v.WRANGLER_4164_PROVENANCE, 'package-lock.json'):
                modified.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: modified if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_mac_widget_successor_retains_exact_historical_inputs(self):
        delta = v.mac_widget_delta()
        for name, change in {**delta['changes'], **delta['reference_changes']}.items():
            raw = v.read_before_watch_widget_installation(name)
            with self.subTest(source=name):
                self.assertEqual(v.digest(v.mac_widget_previous_bytes(name, raw)), change['before'])
                with self.assertRaises(ValueError):
                    v.mac_widget_previous_bytes(name, raw + b'\n')

    def test_watch_widget_successor_retains_historical_inputs_and_rejects_tampering(self):
        delta = v.watch_widget_installation_delta()
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            modified = Path(directory) / 'modified'
            for name, change in delta['changes'].items():
                self.assertEqual(v.digest(v.read_before_watch_widget_installation(name)), change['before'])
                modified.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path',
                        side_effect=lambda path: modified if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_protected_supplier_survives_squash_and_branch_cleanup(self):
        # Model main checkout with no PR/intermediate history or object fallback.
        with tempfile.TemporaryDirectory() as name:
            checkout = Path(name)
            subprocess.run(['git', 'init', '--quiet', str(checkout)], check=True)
            subprocess.run(['git', 'fetch', '--quiet', '--no-tags', '--depth=1',
                            str(v.ROOT), v.SUPPLYING_SHA], cwd=checkout, check=True)
            subprocess.run(['git', 'checkout', '--quiet', '--detach', 'FETCH_HEAD'],
                           cwd=checkout, check=True)
            commits = subprocess.check_output(['git', 'rev-list', 'HEAD'],
                                              cwd=checkout, text=True).splitlines()
            self.assertEqual(commits, [v.SUPPLYING_SHA])
            missing = subprocess.run(['git', 'cat-file', '-e',
                                      '81df44c6dbc00f58bb3ca5772cd6836fd9f41c10'],
                                     cwd=checkout, capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            canonical = v.ROOT
            # An old protected checkout alone must NOT validate the new source.
            with patch.object(v, 'ROOT', checkout):
                self.rejects(self.plan)
            # Install only fixed, verified delta inputs; no fetching PR objects.
            additions = (*v.DELTA_SOURCES, *v.DELTA_ADDITIONS, *v.REFERENCE_DELTA, v.DELTA_PATH,
                         v.WORKFLOW_DELTA_SOURCE, v.WORKFLOW_DELTA_PATH,
                         *(record[0] for record in v.DELTA_PROOFS),
                         *v.CLOSED_RECEIVING_MAP_CHANGES, v.CLOSED_RECEIVING_DELTA_PATH,
                         v.CLOSED_RECEIVING_PRODUCT_PATH, *v.RETENTION_SOURCES,
                         v.RETENTION_DELTA_PATH, *v.CATEGORY_SOURCES, v.CATEGORY_DELTA_PATH, *v.MOUNT_SOURCES, v.MOUNT_DELTA_PATH,
                         *v.DEPENDENCY_SOURCES, *v.DEPENDENCY_ADDITIONS,
                         *v.DEPENDENCY_REFERENCE_CHANGES, *v.DEPENDENCY_REFERENCE_ADDITIONS,
                         v.DEPENDENCY_DELTA_PATH, *v.WATCH_SOURCES,
                         *v.WATCH_REFERENCES, v.WATCH_DELTA_PATH, *v.RECEIPT_SOURCES,
                         *v.RECEIPT_REFERENCES, v.RECEIPT_DELTA_PATH, v.RELEASE_RETENTION_DELTA_PATH,
                         v.CLOSED_PRODUCTION_BINDINGS_DELTA_PATH,
                         *v.TOOLCHAIN_REFRESH_SOURCES, *v.TOOLCHAIN_REFRESH_REFERENCES,
                         *v.TOOLCHAIN_REFRESH_ADDITIONS, v.TOOLCHAIN_REFRESH_DELTA_PATH,
                         *v.API_MAINTENANCE_SOURCES, v.API_MAINTENANCE_DELTA_PATH,
                         *v.STABLE_RELEASE_SOURCES, v.STABLE_RELEASE_DELTA_PATH,
                         *v.STABLE_RELEASE_REFERENCES, *v.PUSH_ERASURE_SOURCES,
                         *v.PUSH_ERASURE_REFERENCES, *v.PUSH_ERASURE_ADDITIONS,
                         v.PUSH_ERASURE_DELTA_PATH, v.PRODUCTION_D1_GUARD_REFERENCE,
                         *v.PRODUCTION_D1_GUARD_ADDITIONS, v.PRODUCTION_D1_GUARD_PATH,
                         v.REPOSITORY_NAMESPACE_SMOKE_REFERENCE, v.REPOSITORY_NAMESPACE_DELTA_PATH,
                         *v.SHARED_KEY_ADDRESS_SOURCES, v.SHARED_KEY_ADDRESS_ADDITION,
                         v.SHARED_KEY_ADDRESS_PATH, *v.TESTFLIGHT_PROFILE_SOURCES,
                         *v.TESTFLIGHT_PROFILE_ADDITIONS, *v.TESTFLIGHT_PROFILE_REFERENCES,
                         *v.TESTFLIGHT_PROFILE_REFERENCE_ADDITIONS, v.TESTFLIGHT_PROFILE_PATH,
                         *v.PUBLIC_TRIAL_SOURCES, v.PUBLIC_TRIAL_DELTA_PATH,
                         *v.ALWAYS_ON_SOURCES, *v.ALWAYS_ON_REFERENCES, v.ALWAYS_ON_DELTA_PATH,
                         v.ORG_OPERATIONAL_MANIFEST_PATH_DELTA,
                         *v.WRANGLER_4160_SOURCES, *v.WRANGLER_4160_REFERENCES,
                         v.WRANGLER_4160_PROVENANCE, v.WRANGLER_4160_DELTA_PATH,
                         v.WRANGLER_4164_PROVENANCE, v.WRANGLER_4164_PREVIOUS_PROVENANCE,
                         v.WRANGLER_4164_DELTA_PATH, v.SUPPORTED_BUILDS_DELTA_PATH, *v.SUPPORTED_BUILDS_FILES,
                         v.APPLE_PUSH_ROUTING_PATH, *v.APPLE_PUSH_ROUTING_FILES, v.APPLE_PUSH_ROUTING_REFERENCE,
                         v.WIDGET_ADMISSION_PATH, *v.WIDGET_ADMISSION_SOURCES, *v.WIDGET_ADMISSION_REFERENCES,
                         v.ALERT_ROTATION_PATH, v.ALERT_ROTATION_SOURCE, v.ALERT_ROTATION_REFERENCE,
                         v.MAC_WIDGET_PATH, *v.MAC_WIDGET_SOURCES, *v.MAC_WIDGET_REFERENCES,
                         v.NPM_DEPENDENCY_DELTA, v.NPM_DEPENDENCY_PROVENANCE, *v.NPM_DEPENDENCY_SOURCES,
                         v.PRIVATE_ASK_DJ_REPLY_DELTA, *v.PRIVATE_ASK_DJ_REPLY_SOURCES, *v.PRIVATE_ASK_DJ_REPLY_REFERENCES,
                         v.APPLE_MOMENT_PLATFORM_PATH, v.APPLE_MOMENT_PLATFORM_REFERENCE,
                         v.WATCH_WIDGET_INSTALLATION_PATH, *v.WATCH_WIDGET_INSTALLATION_SOURCES,
                         v.APPLE_PUSH_DELIVERY_PATH, *v.APPLE_PUSH_DELIVERY_SOURCES,
                         *v.APPLE_PUSH_DELIVERY_REFERENCES, *v.APPLE_PUSH_DELIVERY_ADDITIONS,
                         v.ORDINARY_PUSH_REVOCATION_PATH, *v.ORDINARY_PUSH_REVOCATION_SOURCES,
                         *v.ORDINARY_PUSH_REVOCATION_REFERENCES, *v.ORDINARY_PUSH_REVOCATION_ADDITIONS,
                         v.ORDINARY_PUSH_CAPABILITY_PATH, *v.ORDINARY_PUSH_CAPABILITY_SOURCES,
                         *v.ORDINARY_PUSH_CAPABILITY_REFERENCES, *v.ORDINARY_PUSH_CAPABILITY_ADDITIONS,
                         v.HOST_WAKE_CONSENT_EFFECT_PATH, *v.HOST_WAKE_CONSENT_EFFECT_SOURCES,
                         *v.HOST_WAKE_CONSENT_EFFECT_REFERENCES,
                         v.PRIVATE_MOMENT_API_BINDING_PATH, *v.PRIVATE_MOMENT_API_BINDING_SOURCES,
                         *v.PRIVATE_MOMENT_API_BINDING_REFERENCES,
                         v.FOUNDATION_PUSH_LOCALE_PATH, v.FOUNDATION_PUSH_LOCALE_SOURCE,
                         v.HOST_WAKE_INTENT_DISPATCH_PATH, v.HOST_WAKE_INTENT_DISPATCH_SOURCE,
                         v.NATIVE_WIDGET_TESTFLIGHT_PATH, *v.NATIVE_WIDGET_TESTFLIGHT_SOURCES,
                         v.LIVE_ACTIVITY_RELAY_PATH, v.LIVE_ACTIVITY_RELAY_SOURCE,
                         v.ASK_DJ_CREDENTIAL_FENCE_PATH, *v.APPLE_PUSH_ROUTING_FILES,
                         v.HOST_WAKE_DISPATCH_CONSENT_PATH, *v.HOST_WAKE_DISPATCH_CONSENT_SOURCES,
                         *v.HOST_WAKE_DISPATCH_CONSENT_REFERENCES,
                         v.NEUTRAL_PAIRED_RUNTIME_PATH, v.NEUTRAL_PAIRED_RUNTIME_SOURCE,
                         *v.NEUTRAL_PAIRED_RUNTIME_ADDITIONS, *v.NEUTRAL_PAIRED_RUNTIME_REFERENCES,
                         v.ORDINARY_ACTIVITYKIT_RUNTIME_PATH, v.ORDINARY_ACTIVITYKIT_RUNTIME_SOURCE,
                         *v.ORDINARY_ACTIVITYKIT_RUNTIME_ADDITIONS, *v.ORDINARY_ACTIVITYKIT_RUNTIME_REFERENCES,
                         v.ORDINARY_HOST_WAKE_RUNTIME_PATH, v.ORDINARY_HOST_WAKE_RUNTIME_SOURCE,
                         *v.ORDINARY_HOST_WAKE_RUNTIME_ADDITIONS, *v.ORDINARY_HOST_WAKE_RUNTIME_REFERENCES,
                         v.PORTABLE_MOMENTS_RUNTIME_PATH, v.PORTABLE_MOMENTS_RUNTIME_SOURCE,
                         *v.PORTABLE_MOMENTS_RUNTIME_ADDITIONS, *v.PORTABLE_MOMENTS_RUNTIME_REFERENCES,
                         v.ORDINARY_ALERT_RUNTIME_PATH, v.ORDINARY_ALERT_RUNTIME_SOURCE,
                         *v.ORDINARY_ALERT_RUNTIME_ADDITIONS, *v.ORDINARY_ALERT_RUNTIME_REFERENCES,
                         v.ORDINARY_ALERT_ROTATION_PATH, v.ORDINARY_ALERT_ROTATION_SOURCE,
                         *v.ORDINARY_ALERT_ROTATION_REFERENCES,
                         v.ORDINARY_HOST_WAKE_ORIGIN_PATH, *v.ORDINARY_HOST_WAKE_ORIGIN_CHANGES,
                         *v.ORDINARY_HOST_WAKE_ORIGIN_ADDITIONS, *v.ORDINARY_HOST_WAKE_ORIGIN_REFERENCES,
                         v.ORDINARY_ALERT_DELIVERY_PATH, *v.ORDINARY_ALERT_DELIVERY_SOURCES,
                         *v.ORDINARY_ALERT_DELIVERY_ADDITIONS,
                         v.ORDINARY_ALERT_REACQUISITION_PATH, v.ORDINARY_ALERT_REACQUISITION_SOURCE,
                         v.ORDINARY_HOST_WAKE_TARGET_POLICY_PATH, *v.ORDINARY_HOST_WAKE_TARGET_POLICY_CHANGES,
                         v.ORDINARY_ASK_DJ_OUTBOUND_PATH, *v.ORDINARY_ASK_DJ_OUTBOUND_CHANGES,
                         *v.ORDINARY_ASK_DJ_OUTBOUND_ADDITIONS, *v.ORDINARY_ASK_DJ_OUTBOUND_REFERENCES,
                         v.ORDINARY_PAIRED_ENROLLMENT_PATH, *v.ORDINARY_PAIRED_ENROLLMENT_CHANGES,
                         *v.ORDINARY_PAIRED_ENROLLMENT_REFERENCES,
                         v.ORDINARY_APPLE_PUSH_PRODUCTION_PATH,
                         *(name for paths in v.ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS.values() for name in paths),
                         v.APPLE_PUSH_WORKER_REDIRECT_PATH, v.PAIRED_TRANSPORT_EXPIRY_PATH,
                         *(name for paths in v.APPLE_PUSH_WORKER_REDIRECT_INPUTS.values() for name in paths),
                         v.PAIRED_TRANSPORT_RENEWAL_PATH, *v.PAIRED_TRANSPORT_RENEWAL_CHANGES,
                         *v.PAIRED_TRANSPORT_RENEWAL_ADDITIONS, *v.PAIRED_TRANSPORT_RENEWAL_REFERENCES,
                         v.SHARED_ALERT_PROVIDER_PATH,
                         *(name for paths in v.SHARED_ALERT_PROVIDER_INPUTS.values() for name in paths),
                         v.WATCH_MOMENT_OWNER_REFERENCE_PATH, *v.WATCH_MOMENT_OWNER_REFERENCES,
                         *v.WATCH_MOMENT_OWNER_HISTORY,
                         v.MAC_MINI_PROFILE_PATH, v.MAC_EXCEPTION_RETIREMENT_PATH,
                         *(name for paths in v.MAC_MINI_PROFILE_INPUTS.values() for name in paths),
                         v.WORKFLOW_ACTION_DEPENDENCY_PATH,
                         *(name for paths in v.WORKFLOW_ACTION_DEPENDENCY_INPUTS.values() for name in paths),
                         v.RUNTIME_DEPENDENCY_LOWER_CHAIN_PATH,
                         'qualification/rendezvous/compatible-runtime-dependency-provenance-v11.json',
                         *(name for paths in v.RUNTIME_DEPENDENCY_LOWER_CHAIN_INPUTS.values() for name in paths),
                         *v.ORG_GOVERNANCE_SOURCES, *v.ORG_GOVERNANCE_REFERENCES,
                         v.ORG_GOVERNANCE_DELTA_PATH,
                         v.POLICY40533_DELTA_PATH, *v.POLICY40533_REFERENCE_ADDITIONS, v.CANONICAL_PIN_DELTA_PATH, v.NATIVE_WIDGET_DELTA_PATH, v.COUNTER_WIDGET_DELTA_PATH, v.ACK_BOUNDS_DELTA_PATH, v.UNIQUE_APPLE_DELTA_PATH, *v.UNIQUE_APPLE_ADDITIONS, *v.NATIVE_WIDGET_CHANGES, *v.NATIVE_WIDGET_ADDITIONS, *v.NATIVE_WIDGET_REFERENCE_CHANGES, *v.NATIVE_WIDGET_REFERENCE_ADDITIONS, v.API_CORE_IDENTITY_DELTA_PATH, v.API_ORG_RELEASE_DELTA_PATH, v.API_ORG_CORE_AUTHORITY_DELTA_PATH,
                         v.API_SHARED_GOVERNANCE_DELTA_PATH, *v.API_SHARED_GOVERNANCE_WORKFLOWS, *v.API_SHARED_GOVERNANCE_MANIFESTS,
                         v.API_GUARD_REFERENCE_DELTA_PATH, v.API_GOVERNANCE_SUMMARY_DELTA_PATH, 'scripts/check_reusable_workflow_refs.sh',
                         v.CORE_GOVERNANCE_TRANSITION_PATH, *v.CORE_GOVERNANCE_WORKFLOWS,
                         *v.CORE_GOVERNANCE_AUXILIARY,
                         'docs/rendezvous/PUBLIC_TESTFLIGHT_TRIAL_V1.md', v.API_41_DELTA_PATH, v.API_41_MANIFEST_DELTA_PATH, *v.API_41_WORKFLOWS, *v.API_41_VERSION_SOURCES)
            transition = json.loads((canonical / v.CORE_GOVERNANCE_TRANSITION_PATH).read_bytes())
            current = {**self.plan['source_hashes'], **self.plan['reference_hashes']}
            toolchain = v.wrangler_41770_toolchain_delta()
            self.assertEqual(current.pop(v.WRANGLER_41770_TOOLCHAIN_PATH), v.WRANGLER_41770_TOOLCHAIN_PIN)
            self.assertEqual(current.pop(v.WRANGLER_41770_TOOLCHAIN_PROVENANCE),
                             toolchain['reference_additions'][v.WRANGLER_41770_TOOLCHAIN_PROVENANCE])
            for group in ('changes', 'reference_changes'):
                for name, change in toolchain[group].items():
                    self.assertEqual(current[name], change['after'])
                    current[name] = change['before']
            catalog_reader = v.catalog_reader_action_delta()
            self.assertEqual(current.pop(v.CATALOG_READER_ACTION_PATH), v.CATALOG_READER_ACTION_PIN)
            for name, change in catalog_reader['reference_changes'].items():
                self.assertEqual(current[name], change['after'])
                current[name] = change['before']
            artwork_clock = v.activitykit_artwork_clock_delta()
            for group in ('changes', 'reference_changes'):
                for name, change in artwork_clock[group].items():
                    self.assertEqual(current[name], change['after'])
                    current[name] = change['before']
            self.assertEqual(current.pop(v.ACTIVITYKIT_ARTWORK_CLOCK_PATH), v.ACTIVITYKIT_ARTWORK_CLOCK_PIN)
            mac_acl = v.mac_full_security_acl_delta()
            for group in ('changes', 'reference_changes'):
                for name, change in mac_acl[group].items():
                    self.assertEqual(current[name], change['after'])
                    current[name] = change['before']
            self.assertEqual(current.pop(v.MAC_FULL_SECURITY_ACL_PATH), v.MAC_FULL_SECURITY_ACL_PIN)
            continuity = v.apple_push_continuity_delta()
            for group in ('changes', 'reference_changes'):
                for name, change in continuity[group].items():
                    self.assertEqual(current[name], change['after'])
                    current[name] = change['before']
            for group in ('source_additions', 'reference_additions'):
                for name, pin in continuity[group].items():
                    self.assertEqual(current.pop(name), pin)
            self.assertEqual(current.pop(v.APPLE_PUSH_CONTINUITY_PATH), v.APPLE_PUSH_CONTINUITY_PIN)
            measurement = v.mac_alert_measurement_delta()
            for group in ('changes', 'reference_changes'):
                for name, change in measurement[group].items():
                    self.assertEqual(current[name], change['after'])
                    current[name] = change['before']
            self.assertEqual(current.pop(v.MAC_ALERT_MEASUREMENT_PATH), v.MAC_ALERT_MEASUREMENT_PIN)
            retry = v.apple_push_retry_delta()
            for group in ('changes', 'reference_changes'):
                for name, change in retry[group].items():
                    self.assertEqual(current[name], change['after'])
                    current[name] = change['before']
            for name, pin in retry['reference_additions'].items():
                self.assertEqual(current.pop(name), pin)
            self.assertEqual(current.pop(v.APPLE_PUSH_RETRY_PATH), v.APPLE_PUSH_RETRY_PIN)
            pinned = {**current, **{name: change['after'] for name, change in transition['workflow_changes'].items()},
                      **{name: change['after'] for name, change in transition['auxiliary_changes'].items()},
                      **{name: change['after'] for name, change in json.loads((canonical / v.API_SHARED_GOVERNANCE_DELTA_PATH).read_bytes())['workflow_changes'].items()},
                      **{name: change['after'] for name, change in json.loads((canonical / v.API_SHARED_GOVERNANCE_DELTA_PATH).read_bytes())['manifest_changes'].items()},
                      **{name: change['after'] for name, change in json.loads((canonical / v.API_GUARD_REFERENCE_DELTA_PATH).read_bytes())['manifest_changes'].items()},
                      'scripts/check_reusable_workflow_refs.sh': json.loads((canonical / v.API_GUARD_REFERENCE_DELTA_PATH).read_bytes())['guard']['after'],
                      **{name: change['after'] for name, change in json.loads((canonical / v.API_GOVERNANCE_SUMMARY_DELTA_PATH).read_bytes())['workflow_changes'].items()},
                      **{name: change['after'] for name, change in json.loads((canonical / v.API_GOVERNANCE_SUMMARY_DELTA_PATH).read_bytes())['manifest_changes'].items()}}
            delta41 = json.loads((canonical / v.API_41_DELTA_PATH).read_bytes())
            pinned.update({name: change['after'] for name, change in {**delta41['workflow_changes'], **delta41['version_source_changes']}.items()})
            manifest41 = json.loads((canonical / v.API_41_MANIFEST_DELTA_PATH).read_bytes())
            pinned.update({name: change['after'] for name, change in manifest41['manifest_changes'].items()})
            canonical_delta = v.canonical_pin_delta()
            pinned.update({name: change['after'] for name, change in {**canonical_delta['workflow_changes'], **canonical_delta['manifest_changes']}.items()})
            native_delta = v.native_widget_delta()
            pinned.update({name: change['after'] for name, change in {**native_delta['changes'], **native_delta['reference_changes']}.items()})
            counter_delta = v.counter_widget_delta()
            pinned.update({name: change['after'] for name, change in {**counter_delta['changes'], **counter_delta['reference_changes']}.items()})
            ack_delta = v.ack_bounds_delta()
            pinned.update({name: change['after'] for name, change in {**ack_delta['changes'], **ack_delta['reference_changes']}.items()})
            unique_delta = v.unique_apple_delta()
            pinned.update({name: change['after'] for name, change in {**unique_delta['changes'], **unique_delta['reference_changes']}.items()})
            policy_delta = v.policy40533_delta()
            pinned.update({name: change['after'] for name, change in {**policy_delta['changes'], **policy_delta['reference_changes']}.items()})
            toolchain_delta = v.wrangler_4164_delta()
            pinned.update({name: change['after'] for name, change in {**toolchain_delta['changes'], **toolchain_delta['reference_changes']}.items()})
            supported = v.supported_builds_delta()
            pinned.update({name: change['after'] for name, change in {**supported['changes'], **supported['reference_changes']}.items()})
            push = v.apple_push_routing_delta()
            pinned.update({name: change['after'] for name, change in push['changes'].items()})
            widget = v.widget_admission_delta()
            pinned.update({name: change['after'] for name, change in {**widget['changes'], **widget['reference_changes']}.items()})
            rotation = v.alert_rotation_delta()
            pinned.update({name: change['after'] for name, change in {**rotation['changes'], **rotation['reference_changes']}.items()})
            mac_widget = v.mac_widget_delta()
            pinned.update({name: change['after'] for name, change in {**mac_widget['changes'], **mac_widget['reference_changes']}.items()})
            npm_dependency = v.npm_dependency_delta()
            pinned.update({name: change['after'] for name, change in {**npm_dependency['changes'], **npm_dependency['reference_changes']}.items()})
            private_reply = v.private_ask_dj_reply_delta()
            for changes in (private_reply['changes'], private_reply['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            moment_platform = v.apple_moment_platform_delta()
            pinned.update({name: change['after'] for name, change in moment_platform['reference_changes'].items()})
            watch_widget = v.watch_widget_installation_delta()
            pinned.update({name: change['after'] for name, change in watch_widget['changes'].items()})
            delivery = v.apple_push_delivery_delta()
            for changes in (delivery['changes'], delivery['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            revocation = v.ordinary_push_revocation_delta()
            for changes in (revocation['changes'], revocation['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            capability = v.ordinary_push_capability_delta()
            for changes in (capability['changes'], capability['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            consent = v.host_wake_consent_effect_delta()
            for changes in (consent['changes'], consent['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            private_moment_binding = v.private_moment_api_binding_delta()
            for changes in (private_moment_binding['changes'], private_moment_binding['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            locale = v.foundation_push_locale_delta()
            for changes in (locale['changes'], locale['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            dispatch = v.host_wake_intent_dispatch_delta()
            pinned.update({name: change['after'] for name, change in dispatch['changes'].items()})
            native_widget_testflight = v.native_widget_testflight_delta()
            pinned.update({name: change['after'] for name, change in native_widget_testflight['changes'].items()})
            live_activity_relay = v.live_activity_relay_delta()
            pinned[v.LIVE_ACTIVITY_RELAY_PATH] = v.LIVE_ACTIVITY_RELAY_PIN
            pinned.update({name: change['after'] for name, change in live_activity_relay['changes'].items()})
            ask_dj_credential_fence = v.ask_dj_credential_fence_delta()
            pinned[v.ASK_DJ_CREDENTIAL_FENCE_PATH] = v.ASK_DJ_CREDENTIAL_FENCE_PIN
            pinned.update({name: change['after'] for name, change in ask_dj_credential_fence['changes'].items()})
            dispatch_consent = v.host_wake_dispatch_consent_delta()
            pinned[v.HOST_WAKE_DISPATCH_CONSENT_PATH] = v.HOST_WAKE_DISPATCH_CONSENT_PIN
            for layer in (dispatch_consent['changes'], dispatch_consent['reference_changes']):
                pinned.update({name: change['after'] for name, change in layer.items()})
            neutral = v.neutral_paired_runtime_delta()
            pinned.update({name: change['after'] for name, change in neutral['changes'].items()})
            activity = v.ordinary_activitykit_runtime_delta()
            pinned.update({name: change['after'] for name, change in activity['changes'].items()})
            host_wake = v.ordinary_host_wake_runtime_delta()
            pinned.update({name: change['after'] for name, change in host_wake['changes'].items()})
            portable = v.portable_moments_runtime_delta()
            pinned[v.PORTABLE_MOMENTS_RUNTIME_PATH] = v.PORTABLE_MOMENTS_RUNTIME_PIN
            pinned.update(portable['source_additions'])
            pinned.update(portable['reference_additions'])
            pinned.update({name: change['after'] for name, change in portable['changes'].items()})
            alert = v.ordinary_alert_runtime_delta()
            pinned[v.ORDINARY_ALERT_RUNTIME_PATH] = v.ORDINARY_ALERT_RUNTIME_PIN
            pinned.update(alert['source_additions'])
            pinned.update(alert['reference_additions'])
            pinned.update({name: change['after'] for name, change in alert['changes'].items()})
            rotation = v.ordinary_alert_rotation_delta()
            pinned[v.ORDINARY_ALERT_ROTATION_PATH] = v.ORDINARY_ALERT_ROTATION_PIN
            pinned.update(rotation['reference_additions'])
            pinned.update({name: change['after'] for name, change in rotation['changes'].items()})
            origin = v.ordinary_host_wake_origin_delta()
            pinned[v.ORDINARY_HOST_WAKE_ORIGIN_PATH] = v.ORDINARY_HOST_WAKE_ORIGIN_PIN
            pinned.update(origin['source_additions'])
            pinned.update(origin['reference_additions'])
            pinned.update({name: change['after'] for name, change in origin['changes'].items()})
            delivery = v.ordinary_alert_delivery_delta()
            pinned[v.ORDINARY_ALERT_DELIVERY_PATH] = v.ORDINARY_ALERT_DELIVERY_PIN
            pinned.update(delivery['source_additions'])
            pinned.update({name: change['after'] for name, change in delivery['changes'].items()})
            reacquisition = v.ordinary_alert_reacquisition_delta()
            pinned[v.ORDINARY_ALERT_REACQUISITION_PATH] = v.ORDINARY_ALERT_REACQUISITION_PIN
            pinned.update({name: change['after'] for name, change in reacquisition['changes'].items()})
            target_policy = v.ordinary_host_wake_target_policy_delta()
            pinned[v.ORDINARY_HOST_WAKE_TARGET_POLICY_PATH] = v.ORDINARY_HOST_WAKE_TARGET_POLICY_PIN
            pinned.update({name: change['after'] for name, change in target_policy['changes'].items()})
            ask_dj = v.ordinary_ask_dj_outbound_delta()
            pinned[v.ORDINARY_ASK_DJ_OUTBOUND_PATH] = v.ORDINARY_ASK_DJ_OUTBOUND_PIN
            pinned.update(ask_dj['source_additions'])
            pinned.update(ask_dj['reference_additions'])
            pinned.update({name: change['after'] for name, change in ask_dj['changes'].items()})
            enrollment = v.ordinary_paired_enrollment_delta()
            pinned[v.ORDINARY_PAIRED_ENROLLMENT_PATH] = v.ORDINARY_PAIRED_ENROLLMENT_PIN
            for changes in (enrollment['changes'], enrollment['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            production = v.ordinary_apple_push_production_delta()
            for changes in (production['changes'], production['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            redirect = v.apple_push_worker_redirect_delta()
            pinned[v.APPLE_PUSH_WORKER_REDIRECT_PATH] = v.APPLE_PUSH_WORKER_REDIRECT_PIN
            pinned.update(redirect['source_additions'])
            for changes in (redirect['changes'], redirect['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
            expiry = v.paired_transport_expiry_delta()
            pinned[v.PAIRED_TRANSPORT_EXPIRY_PATH] = v.PAIRED_TRANSPORT_EXPIRY_PIN
            pinned.update({name: change['after'] for name, change in expiry['changes'].items()})
            workflow = v.runtime_dependency_lower_chain_delta()
            pinned[v.RUNTIME_DEPENDENCY_LOWER_CHAIN_PATH] = v.RUNTIME_DEPENDENCY_LOWER_CHAIN_PIN
            pinned['qualification/rendezvous/compatible-runtime-dependency-provenance-v11.json'] = workflow['provenance_sha256']
            for role in v.RUNTIME_DEPENDENCY_LOWER_CHAIN_INPUTS:
                pinned.update({name: change['after'] for name, change in workflow[role].items()})
            renewal = v.paired_transport_renewal_delta()
            pinned[v.PAIRED_TRANSPORT_RENEWAL_PATH] = v.PAIRED_TRANSPORT_RENEWAL_PIN
            pinned.update(renewal['source_additions'])
            for changes in (renewal['changes'], renewal['reference_changes']):
                pinned.update({name: change['after'] for name, change in changes.items()})
                pinned.update({name: change['after'] for name, change in workflow[role].items()})
            action_refresh = v.workflow_action_dependency_delta()
            pinned[v.WORKFLOW_ACTION_DEPENDENCY_PATH] = v.WORKFLOW_ACTION_DEPENDENCY_PIN
            for role in v.WORKFLOW_ACTION_DEPENDENCY_INPUTS:
                pinned.update({name: change['after'] for name, change in action_refresh[role].items()})
            shared_alert = v.shared_alert_provider_delta()
            pinned[v.SHARED_ALERT_PROVIDER_PATH] = v.SHARED_ALERT_PROVIDER_PIN
            for role in ('changes', 'reference_changes'):
                pinned.update({name: change['after'] for name, change in shared_alert[role].items()})
            for role in ('source_additions', 'reference_additions'):
                pinned.update(shared_alert[role])
            watch_owner = v.watch_moment_owner_reference_delta()
            pinned[v.WATCH_MOMENT_OWNER_REFERENCE_PATH] = v.WATCH_MOMENT_OWNER_REFERENCE_PIN
            for role in ('reference_changes', 'historical_changes'):
                pinned.update({name: change['after'] for name, change in watch_owner[role].items()})
            mac_profile = v.ordinary_mac_mini_profile_delta()
            pinned[v.MAC_MINI_PROFILE_PATH] = v.MAC_MINI_PROFILE_PIN
            for role in v.MAC_MINI_PROFILE_INPUTS:
                pinned.update({name: change['after'] for name, change in mac_profile[role].items()})
            retirement = v.ordinary_mac_exception_retirement_delta()
            pinned[v.MAC_EXCEPTION_RETIREMENT_PATH] = v.MAC_EXCEPTION_RETIREMENT_PIN
            for role in v.MAC_MINI_PROFILE_INPUTS:
                pinned.update({name: change['after'] for name, change in retirement[role].items()})
            integrated = v.integrated_five_push_delta()
            pinned[v.INTEGRATED_FIVE_PUSH_PATH] = v.INTEGRATED_FIVE_PUSH_PIN
            for role in v.INTEGRATED_FIVE_PUSH_ROLES[:3]:
                pinned.update({name: change['after'] for name, change in integrated[role].items()})
            for role in v.INTEGRATED_FIVE_PUSH_ROLES[3:]:
                pinned.update(integrated[role])
            forward = v.apple_project_intake_delta()
            pinned[v.APPLE_PROJECT_INTAKE_PATH] = v.APPLE_PROJECT_INTAKE_PIN
            for role in ('changes', 'reference_changes'):
                pinned.update({name: change['after'] for name, change in forward[role].items()})
            for role in ('source_additions', 'reference_additions'):
                pinned.update(forward[role])
            history = v.intake_history_retention_delta()
            for name, change in history['reference_changes'].items():
                self.assertEqual(pinned[name], change['before'])
                self.assertEqual(v.digest(v.read_before_intake_history_retention(name)), pinned[name])
                pinned[name] = change['after']
            pinned[v.INTAKE_HISTORY_RETENTION_PATH] = v.INTAKE_HISTORY_RETENTION_PIN
            watch = v.watch_actor_ack_delta()
            for role in ('changes', 'reference_changes'):
                for name, change in watch[role].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_watch_actor_ack(name, watch)), change['before'])
                    pinned[name] = change['after']
            for role in ('source_additions', 'reference_additions'):
                pinned.update(watch[role])
            pinned[v.WATCH_ACTOR_ACK_PATH] = v.WATCH_ACTOR_ACK_PIN
            reader = v.watch_receipt_reader_delta()
            for role in ('changes', 'reference_changes'):
                for name, change in reader[role].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_watch_receipt_reader(name, reader)), change['before'])
                    pinned[name] = change['after']
            for role in ('source_additions', 'reference_additions'):
                pinned.update(reader[role])
            pinned[v.WATCH_RECEIPT_READER_PATH] = v.WATCH_RECEIPT_READER_PIN
            release = v.api_release_version_input_delta()
            for name, change in release['reference_changes'].items():
                self.assertEqual(pinned[name], change['before'])
                self.assertEqual(v.digest(v.read_before_api_release_version_input(name)), change['before'])
                pinned[name] = change['after']
            pinned[v.API_RELEASE_VERSION_INPUT_PATH] = v.API_RELEASE_VERSION_INPUT_PIN
            fixture = v.composition_minute_fixture_delta()
            for group in ('changes', 'reference_changes'):
                for name, change in fixture[group].items():
                    # This source is not overridden by the sparse-clone's
                    # historical reference layers; its final pin is already
                    # present via the validated preparation manifest.
                    self.assertEqual(pinned[name], change['after' if group == 'changes' else 'before'])
                    self.assertEqual(v.digest(v.read_before_composition_minute_fixture(name)), change['before'])
                    pinned[name] = change['after']
            pinned[v.COMPOSITION_MINUTE_FIXTURE_PATH] = v.COMPOSITION_MINUTE_FIXTURE_PIN
            device_test = v.device_test_push_delta()
            for group, map_name in (('changes', 'source_hashes'), ('reference_changes', 'reference_hashes')):
                for name, change in device_test[group].items():
                    self.assertEqual(v.digest(v.read_before_broker_custody(name)), change['after'])
                    self.assertEqual(v.digest(v.read_before_device_test_push(name)), change['before'])
                    pinned[name] = change['after']
            pinned[v.DEVICE_TEST_PUSH_PATH] = v.DEVICE_TEST_PUSH_PIN
            broker = v.broker_custody_delta()
            broker_files = [v.BROKER_CUSTODY_PATH]
            pinned[v.BROKER_CUSTODY_PATH] = v.BROKER_CUSTODY_PIN
            for group in ('changes', 'reference_changes'):
                for name, change in broker[group].items():
                    self.assertEqual(v.digest(v.read_before_broker_custody(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            for group in ('source_additions', 'reference_additions'):
                pinned.update(broker[group])
                broker_files.extend(broker[group])
            recipient = v.ask_recipient_delta()
            pinned[v.ASK_RECIPIENT_PATH] = v.ASK_RECIPIENT_PIN
            broker_files.append(v.ASK_RECIPIENT_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in recipient[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_ask_recipient(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            widget = v.mobile_widget_delta()
            pinned[v.MOBILE_WIDGET_PATH] = v.MOBILE_WIDGET_PIN
            broker_files.append(v.MOBILE_WIDGET_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in widget[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_mobile_widget(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            for name, value in widget['reference_additions'].items():
                self.assertEqual(pinned[name], value)
                broker_files.append(name)
            native_watch = v.internal_watch_delta()
            pinned[v.INTERNAL_WATCH_PATH] = v.INTERNAL_WATCH_PIN
            broker_files.append(v.INTERNAL_WATCH_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in native_watch[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_internal_watch(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            for name, value in native_watch['reference_additions'].items():
                self.assertEqual(pinned[name], value)
                broker_files.append(name)
            project = v.mobile_project_release_delta()
            pinned[v.MOBILE_PROJECT_RELEASE_PATH] = v.MOBILE_PROJECT_RELEASE_PIN
            broker_files.append(v.MOBILE_PROJECT_RELEASE_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in project[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_mobile_project_release(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            controller = v.widget_controller_delta()
            policy = v.WIDGET_CONTROLLER_POLICY
            self.assertEqual(pinned[policy], controller['reference_changes'][policy]['after'])
            pinned[policy] = v.digest(v.before_widget_controller(policy))
            for name, value in project['reference_additions'].items():
                self.assertEqual(pinned[name], value)
                broker_files.append(name)
            diagnostics = v.native_push_diagnostics_delta()
            pinned[v.NATIVE_PUSH_DIAGNOSTICS_PATH] = v.NATIVE_PUSH_DIAGNOSTICS_PIN
            broker_files.append(v.NATIVE_PUSH_DIAGNOSTICS_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in diagnostics[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_native_push_diagnostics(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            for name, value in diagnostics['source_additions'].items():
                self.assertEqual(v.digest(v.read_before_relay_registration_reason(name)), value)
                pinned[name] = value
                broker_files.append(name)
            reason = v.relay_registration_reason_delta()
            pinned[v.RELAY_REGISTRATION_REASON_PATH] = v.RELAY_REGISTRATION_REASON_PIN
            broker_files.append(v.RELAY_REGISTRATION_REASON_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in reason[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_relay_registration_reason(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            vite = v.vite_toolchain_delta()
            pinned[v.VITE_TOOLCHAIN_PATH] = v.VITE_TOOLCHAIN_PIN
            broker_files.extend((v.VITE_TOOLCHAIN_PATH, v.VITE_TOOLCHAIN_PROVENANCE))
            pinned.update(vite['reference_additions'])
            for group in ('changes', 'reference_changes'):
                for name, change in vite[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_vite_toolchain(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            wrangler = v.wrangler_toolchain_delta()
            pinned[v.WRANGLER_TOOLCHAIN_PATH] = v.WRANGLER_TOOLCHAIN_PIN
            broker_files.extend((v.WRANGLER_TOOLCHAIN_PATH, v.WRANGLER_TOOLCHAIN_PROVENANCE))
            pinned.update(wrangler['reference_additions'])
            for group in ('changes', 'reference_changes'):
                for name, change in wrangler[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_wrangler_toolchain(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            wrangler = v.wrangler_41731_toolchain_delta()
            pinned[v.WRANGLER_41731_TOOLCHAIN_PATH] = v.WRANGLER_41731_TOOLCHAIN_PIN
            broker_files.extend((v.WRANGLER_41731_TOOLCHAIN_PATH, v.WRANGLER_41731_TOOLCHAIN_PROVENANCE))
            pinned.update(wrangler['reference_additions'])
            for group in ('changes', 'reference_changes'):
                for name, change in wrangler[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_wrangler_41731_toolchain(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            renewal_phases = v.relay_renewal_failure_phases_delta()
            pinned[v.RELAY_RENEWAL_FAILURE_PHASES_PATH] = v.RELAY_RENEWAL_FAILURE_PHASES_PIN
            broker_files.append(v.RELAY_RENEWAL_FAILURE_PHASES_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in renewal_phases[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_relay_renewal_failure_phases(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            watch_restore = v.watch_widget_receipt_delta()
            pinned[v.WATCH_WIDGET_RECEIPT_PATH] = v.WATCH_WIDGET_RECEIPT_PIN
            broker_files.append(v.WATCH_WIDGET_RECEIPT_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in watch_restore[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_watch_widget_receipt(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            expired_recovery = v.expired_apple_evidence_recovery_delta()
            pinned[v.EXPIRED_APPLE_EVIDENCE_RECOVERY_PATH] = v.EXPIRED_APPLE_EVIDENCE_RECOVERY_PIN
            broker_files.append(v.EXPIRED_APPLE_EVIDENCE_RECOVERY_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in expired_recovery[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_expired_apple_evidence_recovery(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            widget_successor = v.widget_first_key_successor_delta()
            pinned[v.WIDGET_FIRST_KEY_SUCCESSOR_PATH] = v.WIDGET_FIRST_KEY_SUCCESSOR_PIN
            broker_files.append(v.WIDGET_FIRST_KEY_SUCCESSOR_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in widget_successor[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_widget_first_key_successor(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            status_retry = v.apple_status_retry_delta()
            pinned[v.APPLE_STATUS_RETRY_PATH] = v.APPLE_STATUS_RETRY_PIN
            broker_files.append(v.APPLE_STATUS_RETRY_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in status_retry[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_apple_status_retry(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            mac_widget = v.mac_widget_cdhash_delta()
            pinned[v.MAC_WIDGET_CDHASH_PATH] = v.MAC_WIDGET_CDHASH_PIN
            broker_files.append(v.MAC_WIDGET_CDHASH_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in mac_widget[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_mac_widget_cdhash(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            for name, change in controller['reference_changes'].items():
                self.assertEqual(pinned[name], change['before'])
                self.assertEqual(v.digest(v.before_widget_controller(name)), change['before'])
                pinned[name] = change['after']
            pinned[v.WIDGET_CONTROLLER_DELTA] = v.WIDGET_CONTROLLER_PIN
            broker_files.append(v.WIDGET_CONTROLLER_DELTA)
            moment_copy = v.moment_copy_delta()
            for name, change in moment_copy['reference_changes'].items():
                self.assertEqual(v.digest(v.read_before_moment_copy(name)), change['before'])
                self.assertEqual(v.digest(v.read_before_dj_contribution(name)), change['after'])
                pinned[name] = change['after']
                broker_files.append(name)
            for name, pin in moment_copy['reference_additions'].items():
                self.assertEqual(v.digest(v.read_before_dj_contribution(name)), pin)
                pinned[name] = pin
                broker_files.append(name)
            pinned[v.MOMENT_COPY_PATH] = v.MOMENT_COPY_PIN
            broker_files.append(v.MOMENT_COPY_PATH)
            for name, change in v.dj_contribution_delta().items():
                self.assertEqual(pinned[name], change['before'])
                self.assertEqual(v.digest(v.read_before_apple_push_retry(name)), change['after'])
                pinned[name] = change['after']
                broker_files.append(name)
            pinned[v.DJ_CONTRIBUTION_DELTA] = v.DJ_CONTRIBUTION_PIN
            broker_files.append(v.DJ_CONTRIBUTION_DELTA)
            for group, plan_key in (('changes', 'source_hashes'), ('reference_changes', 'reference_hashes')):
                for name, change in retry[group].items():
                    self.assertEqual(v.digest(v.read_before_mac_alert_measurement(name)), change['after'])
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_apple_push_retry(name, retry)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            for name, pin in retry['reference_additions'].items():
                self.assertNotIn(name, pinned)
                pinned[name] = pin
                broker_files.append(name)
            pinned[v.APPLE_PUSH_RETRY_PATH] = v.APPLE_PUSH_RETRY_PIN
            broker_files.append(v.APPLE_PUSH_RETRY_PATH)
            for group, plan_key in (('changes', 'source_hashes'), ('reference_changes', 'reference_hashes')):
                for name, change in measurement[group].items():
                    self.assertEqual(v.digest(v.read_before_apple_push_continuity(name)), change['after'])
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_mac_alert_measurement(name, measurement)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            pinned[v.MAC_ALERT_MEASUREMENT_PATH] = v.MAC_ALERT_MEASUREMENT_PIN
            broker_files.append(v.MAC_ALERT_MEASUREMENT_PATH)
            artwork_clock = v.activitykit_artwork_clock_delta()
            for group, plan_key in (('changes', 'source_hashes'), ('reference_changes', 'reference_hashes')):
                for name, change in continuity[group].items():
                    self.assertEqual(v.digest(v.read_before_mac_full_security_acl(name, mac_acl)), change['after'])
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_apple_push_continuity(name, continuity)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            for group in ('source_additions', 'reference_additions'):
                for name, pin in continuity[group].items():
                    self.assertNotIn(name, pinned)
                    pinned[name] = pin
                    broker_files.append(name)
            pinned[v.APPLE_PUSH_CONTINUITY_PATH] = v.APPLE_PUSH_CONTINUITY_PIN
            broker_files.append(v.APPLE_PUSH_CONTINUITY_PATH)
            for group, plan_key in (('changes', 'source_hashes'), ('reference_changes', 'reference_hashes')):
                for name, change in mac_acl[group].items():
                    self.assertEqual(v.digest(v.read_before_activitykit_artwork_clock(name, artwork_clock)), change['after'])
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_mac_full_security_acl(name, mac_acl)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            pinned[v.MAC_FULL_SECURITY_ACL_PATH] = v.MAC_FULL_SECURITY_ACL_PIN
            broker_files.append(v.MAC_FULL_SECURITY_ACL_PATH)
            for group, plan_key in (('changes', 'source_hashes'), ('reference_changes', 'reference_hashes')):
                for name, change in artwork_clock[group].items():
                    catalog_change = catalog_reader['reference_changes'].get(name)
                    later_pin = change['after']
                    if catalog_change is not None:
                        self.assertEqual(catalog_change['before'], later_pin)
                        later_pin = catalog_change['after']
                    toolchain_change = toolchain[group].get(name)
                    if toolchain_change is not None:
                        self.assertEqual(toolchain_change['before'], later_pin)
                        later_pin = toolchain_change['after']
                    self.assertEqual(self.plan[plan_key][name], later_pin)
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_activitykit_artwork_clock(name, artwork_clock)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            pinned[v.ACTIVITYKIT_ARTWORK_CLOCK_PATH] = v.ACTIVITYKIT_ARTWORK_CLOCK_PIN
            broker_files.append(v.ACTIVITYKIT_ARTWORK_CLOCK_PATH)
            for name, change in catalog_reader['reference_changes'].items():
                self.assertEqual(pinned[name], change['before'])
                self.assertEqual(v.digest(v.read_before_catalog_reader_action(name)), change['before'])
                pinned[name] = change['after']
                broker_files.append(name)
            for name, change in catalog_reader['other_changes'].items():
                self.assertEqual(v.digest(v.read_before_catalog_reader_action(name)), change['before'])
                pinned[name] = change['after']
                broker_files.append(name)
            pinned[v.CATALOG_READER_ACTION_PATH] = v.CATALOG_READER_ACTION_PIN
            broker_files.append(v.CATALOG_READER_ACTION_PATH)
            for group in ('changes', 'reference_changes'):
                for name, change in toolchain[group].items():
                    self.assertEqual(pinned[name], change['before'])
                    self.assertEqual(v.digest(v.read_before_wrangler_41770_toolchain(name)), change['before'])
                    pinned[name] = change['after']
                    broker_files.append(name)
            pinned.update(toolchain['reference_additions'])
            pinned[v.WRANGLER_41770_TOOLCHAIN_PATH] = v.WRANGLER_41770_TOOLCHAIN_PIN
            broker_files.extend((v.WRANGLER_41770_TOOLCHAIN_PATH, v.WRANGLER_41770_TOOLCHAIN_PROVENANCE))
            for path in dict.fromkeys((*broker_files, *additions, v.API_RELEASE_VERSION_INPUT_PATH, *release['reference_changes'],
                                       v.DEVICE_TEST_PUSH_PATH, *device_test['changes'], *device_test['reference_changes'],
                                       v.COMPOSITION_MINUTE_FIXTURE_PATH, *fixture['changes'], *fixture['reference_changes'], v.INTAKE_HISTORY_RETENTION_PATH, *history['reference_changes'],
                                       v.INTEGRATED_FIVE_PUSH_PATH, v.APPLE_PROJECT_INTAKE_PATH, v.WATCH_ACTOR_ACK_PATH,
                                       *(name for role in v.WATCH_ACTOR_ACK_ROLES for name in watch[role]),
                                       v.WATCH_RECEIPT_READER_PATH,
                                       *(name for role in v.WATCH_RECEIPT_READER_ROLES for name in reader[role]),
                                       *(name for role in v.INTEGRATED_FIVE_PUSH_ROLES for name in integrated[role]),
                                       *(name for role in v.APPLE_PROJECT_INTAKE_INPUTS for name in forward[role]))):
                raw = (canonical / path).read_bytes()
                expected = pinned[path]
                self.assertEqual(v.digest(raw), expected)
                destination = checkout / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(raw)
            with patch.object(v, 'ROOT', checkout):
                out = v.validate(self.plan)
            self.assertFalse(out['activation_allowed'])
            self.assertEqual(out['open_gate_count'], 22)

    def test_baseline_source_is_machine_distinguished_from_effective_source(self):
        integrated = v.integrated_five_push_delta()
        provenance = dict(v.SOURCE_PROVENANCE, integrated_five_push_delta_sha256=v.INTEGRATED_FIVE_PUSH_PIN,
                          integrated_five_push_source_map_sha256=integrated['effective_source_map_sha256'],
                          apple_project_intake_delta_sha256=v.APPLE_PROJECT_INTAKE_PIN,
                          apple_project_intake_source_map_sha256=v.APPLE_PROJECT_INTAKE_MAP,
                          apple_project_intake_history_retention_delta_sha256=v.INTAKE_HISTORY_RETENTION_PIN,
                          watch_actor_ack_delta_sha256=v.WATCH_ACTOR_ACK_PIN,
                          watch_actor_ack_source_map_sha256=v.WATCH_ACTOR_ACK_MAP,
                          watch_receipt_reader_delta_sha256=v.WATCH_RECEIPT_READER_PIN,
                          watch_receipt_reader_source_map_sha256=v.WATCH_RECEIPT_READER_MAP)
        self.assertEqual(self.plan['source_provenance'], provenance)
        self.assertEqual(v.validate(self.plan)['source_provenance'], provenance)
        for field, value in [('kind', 'CURRENT_MAIN'), ('baseline_sha', 'f' * 40),
                             ('delta_sha256', 'f' * 64),
                             ('effective_source_map_sha256', 'f' * 64)]:
            plan = copy.deepcopy(self.plan)
            plan['source_provenance'][field] = value
            self.rejects(plan)
        del self.plan['source_provenance']
        self.rejects(self.plan)

    def delta(self):
        return v.decode((v.ROOT / v.DELTA_PATH).read_bytes())

    def rejects_changed_proof(self, path, changed):
        original = v.pinned_working_proof
        with patch.object(v, 'pinned_working_proof', side_effect=lambda name, pin:
                          changed if name == path else original(name, pin)):
            self.rejects(self.plan)

    def test_apple_push_continuity_requires_exact_originals_and_does_not_authorize(self):
        for key, value in (('activation_allowed', True), ('base_source', '0' * 40),
                           ('effective_source_map_sha256', '0' * 64), ('baseline_source_map_sha256', '0' * 64)):
            forged = copy.deepcopy(v.apple_push_continuity_delta())
            forged[key] = value
            self.rejects_changed_proof(v.APPLE_PUSH_CONTINUITY_PATH, forged)
        for group in v.APPLE_PUSH_CONTINUITY_INPUTS:
            forged = copy.deepcopy(v.apple_push_continuity_delta())
            forged[group]['src/index.ts'] = '0' * 64
            self.rejects_changed_proof(v.APPLE_PUSH_CONTINUITY_PATH, forged)
        for group in ('changes', 'reference_changes'):
            for name, change in v.apple_push_continuity_delta()[group].items():
                with self.subTest(path=name), self.assertRaises(ValueError):
                    v.restore_pinned_dependency_input((v.ROOT / name).read_bytes() + b' ', change)

    def test_mac_alert_measurement_cannot_authorize_expand_or_rebase(self):
        for key, value in (('activation_allowed', True), ('base_source', '0' * 40),
                           ('effective_source_map_sha256', '0' * 64), ('baseline_source_map_sha256', '0' * 64)):
            forged = copy.deepcopy(v.mac_alert_measurement_delta())
            forged[key] = value
            self.rejects_changed_proof(v.MAC_ALERT_MEASUREMENT_PATH, forged)
        forged = copy.deepcopy(v.mac_alert_measurement_delta())
        forged['reference_changes']['src/index.ts'] = {}
        self.rejects_changed_proof(v.MAC_ALERT_MEASUREMENT_PATH, forged)

    def test_watch_actor_ack_layer_cannot_authorize_or_expand(self):
        for field in ('production_effect_authorized', 'migration_authorized'):
            forged = copy.deepcopy(v.watch_actor_ack_delta())
            forged[field] = True
            self.rejects_changed_proof(v.WATCH_ACTOR_ACK_PATH, forged)
        forged = copy.deepcopy(v.watch_actor_ack_delta())
        forged['source_additions']['src/index.ts'] = 'f' * 64
        self.rejects_changed_proof(v.WATCH_ACTOR_ACK_PATH, forged)

    def test_watch_receipt_reader_layer_cannot_authorize_or_expand(self):
        for field in ('production_effect_authorized', 'migration_authorized'):
            forged = copy.deepcopy(v.watch_receipt_reader_delta())
            forged[field] = True
            self.rejects_changed_proof(v.WATCH_RECEIPT_READER_PATH, forged)
        forged = copy.deepcopy(v.watch_receipt_reader_delta())
        forged['source_additions']['src/index.ts'] = 'f' * 64
        self.rejects_changed_proof(v.WATCH_RECEIPT_READER_PATH, forged)

    def test_qualification_workflow_delta_cannot_expand_or_forge_history(self):
        original = v.pinned_working_proof(v.WORKFLOW_DELTA_PATH, v.WORKFLOW_DELTA_SHA256)
        for mutation in ('extra-source', 'wrong-original', 'no-change', 'wrong-new', 'wrong-scope', 'empty'):
            changed = copy.deepcopy(original)
            item = changed['changes'][v.WORKFLOW_DELTA_SOURCE]
            if mutation == 'extra-source':
                changed['changes']['src/index.ts'] = dict(item)
            elif mutation == 'wrong-original':
                item['before'] = 'f' * 64
            elif mutation == 'no-change':
                item['after'] = item['before']
            elif mutation == 'wrong-new':
                item['after'] = 'f' * 64
            elif mutation == 'wrong-scope':
                changed['scope'] = 'ACTIVATION'
            else:
                changed['changes'] = {}
            with self.subTest(mutation=mutation):
                self.rejects_changed_proof(v.WORKFLOW_DELTA_PATH, changed)

    def test_watch_topic_delta_preserves_history_and_closed_activation(self):
        before, _ = v.baseline_before_watch_topic()
        after, _ = v.baseline_before_watch_registration_receipt()
        self.assertEqual(len(before), len(after))
        self.assertEqual({k for k in before if before[k] != after[k]}, {'wrangler.jsonc', 'rendezvous-build-inputs.json'})
        proof = v.pinned_working_proof(v.WATCH_DELTA_PATH, v.WATCH_DELTA_SHA256)
        self.assertFalse(proof['public_activation_allowed'])
        self.assertFalse(proof['production_effect_authorized'])
        self.assertEqual(proof['reference_changes']['wrangler.jsonc'], proof['source_changes']['wrangler.jsonc'])

    def test_watch_topic_delta_rejects_forgery_and_scope_expansion(self):
        original = v.pinned_working_proof(v.WATCH_DELTA_PATH, v.WATCH_DELTA_SHA256)
        for mutation in ('scope', 'base_source', 'baseline_source_map_sha256',
                         'effective_source_map_sha256', 'public_activation_allowed',
                         'production_effect_authorized', 'extra-source', 'extra-reference',
                         'missing-source', 'before', 'after', 'reference-before', 'reference-after'):
            proof = copy.deepcopy(original)
            if mutation in ('public_activation_allowed', 'production_effect_authorized'):
                proof[mutation] = True
            elif mutation == 'scope': proof['scope'] = 'ACTIVATION'
            elif mutation == 'base_source': proof['base_source'] = 'f' * 40
            elif mutation.endswith('source_map_sha256'): proof[mutation] = 'f' * 64
            elif mutation == 'extra-source': proof['source_changes']['src/index.ts'] = {'before': 'a'*64, 'after': 'b'*64}
            elif mutation == 'extra-reference': proof['reference_changes']['unreviewed.json'] = {'before': 'a'*64, 'after': 'b'*64}
            elif mutation == 'missing-source': proof['source_changes'] = {}
            elif mutation in ('before', 'after'): proof['source_changes']['wrangler.jsonc'][mutation] = 'f'*64
            else: proof['reference_changes']['wrangler.jsonc'][mutation.split('-')[1]] = 'f'*64
            with self.subTest(mutation=mutation):
                self.rejects_changed_proof(v.WATCH_DELTA_PATH, proof)

    def test_dependency_refresh_is_closed_and_retains_installed_history(self):
        proof = v.pinned_working_proof(v.DEPENDENCY_DELTA_PATH, v.DEPENDENCY_DELTA_SHA256)
        self.assertEqual(len(proof['source_changes']), 6)
        self.assertEqual(len(proof['source_additions']), 1)
        self.assertEqual(len(proof['installed_changes']), 1)
        self.assertFalse(proof['public_activation_allowed'])
        self.assertFalse(proof['production_effect_authorized'])
        self.assertEqual(len(v.baseline_before_dependency_refresh()[0]), 144)
        later_sources = (
            v.NATIVE_WIDGET_ADDITIONS | v.UNIQUE_APPLE_ADDITIONS | v.NEUTRAL_PAIRED_RUNTIME_ADDITIONS
            | v.ORDINARY_ACTIVITYKIT_RUNTIME_ADDITIONS | v.ORDINARY_HOST_WAKE_RUNTIME_ADDITIONS
            | v.PORTABLE_MOMENTS_RUNTIME_ADDITIONS | v.ORDINARY_ALERT_RUNTIME_ADDITIONS
            | v.ORDINARY_HOST_WAKE_ORIGIN_ADDITIONS | v.ORDINARY_ALERT_DELIVERY_ADDITIONS
            | v.ORDINARY_ASK_DJ_OUTBOUND_ADDITIONS
            | v.ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS['source_additions']
            | v.APPLE_PUSH_WORKER_REDIRECT_INPUTS['source_additions']
            | v.PAIRED_TRANSPORT_RENEWAL_ADDITIONS | v.SHARED_ALERT_PROVIDER_INPUTS['source_additions']
            | v.integrated_five_push_delta()['source_additions'].keys()
            | v.apple_project_intake_delta()['source_additions'].keys()
            | v.watch_actor_ack_delta()['source_additions'].keys()
            | v.watch_receipt_reader_delta()['source_additions'].keys()
            | v.broker_custody_delta()['source_additions'].keys()
            | v.native_push_diagnostics_delta()['source_additions'].keys()
            | v.apple_push_continuity_delta()['source_additions'].keys()
        )
        self.assertEqual(len(v.baseline()[0].keys() - later_sources), 148)

    def test_ordinary_apple_push_production_source_qualifies_without_deployment_authority(self):
        delta = v.ordinary_apple_push_production_delta()
        self.assertIs(delta['production_effect_authorized'], False)
        self.assertEqual(delta['baseline_source_map_sha256'], v.ORDINARY_PAIRED_ENROLLMENT_MAP)
        redirect = v.apple_push_worker_redirect_delta()
        self.assertIs(redirect['production_effect_authorized'], False)
        self.assertEqual(redirect['baseline_source_map_sha256'], delta['effective_source_map_sha256'])
        refresh = v.runtime_dependency_lower_chain_delta()
        renewal = v.paired_transport_renewal_delta()
        self.assertIs(renewal['production_effect_authorized'], False)
        self.assertEqual(renewal['baseline_source_map_sha256'], refresh['effective_source_map_sha256'])
        current = dict(self.plan['source_hashes'])
        toolchain = v.wrangler_41770_toolchain_delta()
        self.assertIs(toolchain['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), toolchain['effective_source_map_sha256'])
        for name, change in toolchain['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_wrangler_41770_toolchain(name)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), toolchain['baseline_source_map_sha256'])
        artwork_clock = v.activitykit_artwork_clock_delta()
        self.assertIs(artwork_clock['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), artwork_clock['effective_source_map_sha256'])
        for name, change in artwork_clock['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_activitykit_artwork_clock(name, artwork_clock)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), artwork_clock['baseline_source_map_sha256'])
        mac_acl = v.mac_full_security_acl_delta()
        self.assertIs(mac_acl['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), mac_acl['effective_source_map_sha256'])
        for name, change in mac_acl['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_mac_full_security_acl(name, mac_acl)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), mac_acl['baseline_source_map_sha256'])
        continuity = v.apple_push_continuity_delta()
        self.assertIs(continuity['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), continuity['effective_source_map_sha256'])
        for name, change in continuity['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_apple_push_continuity(name, continuity)), change['before'])
            current[name] = change['before']
        for name, pin in continuity['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
        self.assertEqual(v.source_map_digest(current), continuity['baseline_source_map_sha256'])
        measurement = v.mac_alert_measurement_delta()
        self.assertIs(measurement['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), measurement['effective_source_map_sha256'])
        for name, change in measurement['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_mac_alert_measurement(name, measurement)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), measurement['baseline_source_map_sha256'])
        retry = v.apple_push_retry_delta()
        self.assertIs(retry['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), retry['effective_source_map_sha256'])
        for name, change in retry['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_apple_push_retry(name, retry)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), retry['baseline_source_map_sha256'])
        mac_widget = v.mac_widget_cdhash_delta()
        self.assertIs(mac_widget['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), mac_widget['effective_source_map_sha256'])
        for name, change in mac_widget['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), mac_widget['baseline_source_map_sha256'])
        status_retry = v.apple_status_retry_delta()
        self.assertIs(status_retry['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), status_retry['effective_source_map_sha256'])
        for name, change in status_retry['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), status_retry['baseline_source_map_sha256'])
        widget_successor = v.widget_first_key_successor_delta()
        self.assertIs(widget_successor['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), widget_successor['effective_source_map_sha256'])
        for name, change in widget_successor['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), widget_successor['baseline_source_map_sha256'])
        expired_recovery = v.expired_apple_evidence_recovery_delta()
        self.assertIs(expired_recovery['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), expired_recovery['effective_source_map_sha256'])
        for name, change in expired_recovery['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), expired_recovery['baseline_source_map_sha256'])
        watch_restore = v.watch_widget_receipt_delta()
        self.assertIs(watch_restore['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), watch_restore['effective_source_map_sha256'])
        for name, change in watch_restore['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), watch_restore['baseline_source_map_sha256'])
        renewal_phases = v.relay_renewal_failure_phases_delta()
        self.assertIs(renewal_phases['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), renewal_phases['effective_source_map_sha256'])
        for name, change in renewal_phases['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), renewal_phases['baseline_source_map_sha256'])

        wrangler = v.wrangler_41731_toolchain_delta()
        self.assertIs(wrangler['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), wrangler['effective_source_map_sha256'])
        for name, change in wrangler['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), wrangler['baseline_source_map_sha256'])

        wrangler = v.wrangler_toolchain_delta()
        self.assertIs(wrangler['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), wrangler['effective_source_map_sha256'])
        for name, change in wrangler['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), wrangler['baseline_source_map_sha256'])
        vite = v.vite_toolchain_delta()
        self.assertIs(vite['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), vite['effective_source_map_sha256'])
        for name, change in vite['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), vite['baseline_source_map_sha256'])
        reason = v.relay_registration_reason_delta()
        self.assertIs(reason['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), reason['effective_source_map_sha256'])
        for name, change in reason['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), reason['baseline_source_map_sha256'])
        diagnostics = v.native_push_diagnostics_delta()
        self.assertIs(diagnostics['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), diagnostics['effective_source_map_sha256'])
        for name, change in diagnostics['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        for name, pin in diagnostics['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
        self.assertEqual(v.source_map_digest(current), diagnostics['baseline_source_map_sha256'])
        project = v.mobile_project_release_delta()
        self.assertIs(project['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), project['effective_source_map_sha256'])
        for name, change in project['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), project['baseline_source_map_sha256'])
        native_watch = v.internal_watch_delta()
        self.assertIs(native_watch['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), native_watch['effective_source_map_sha256'])
        for name, change in native_watch['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), native_watch['baseline_source_map_sha256'])
        widget = v.mobile_widget_delta()
        self.assertIs(widget['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), widget['effective_source_map_sha256'])
        for name, change in widget['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        recipient = v.ask_recipient_delta()
        self.assertIs(recipient['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), recipient['effective_source_map_sha256'])
        for name, change in recipient['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        broker = v.broker_custody_delta()
        self.assertEqual(v.source_map_digest(current), broker['effective_source_map_sha256'])
        for name, pin in broker['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
        for name, change in broker['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        device_test = v.device_test_push_delta()
        self.assertIs(device_test['production_effect_authorized'], False)
        self.assertEqual(v.source_map_digest(current), device_test['effective_source_map_sha256'])
        for name, change in device_test['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_device_test_push(name)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), device_test['baseline_source_map_sha256'])
        fixture = v.composition_minute_fixture_delta()
        self.assertIs(fixture['activation_allowed'], False)
        self.assertEqual(v.source_map_digest(current), fixture['effective_source_map_sha256'])
        for name, change in fixture['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.safe_path(name).read_bytes()), change['after'])
            self.assertEqual(v.digest(v.read_before_composition_minute_fixture(name)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), fixture['baseline_source_map_sha256'])
        reader = v.watch_receipt_reader_delta()
        self.assertIs(reader['production_effect_authorized'], False)
        self.assertIs(reader['migration_authorized'], False)
        self.assertEqual(v.source_map_digest(current), reader['effective_source_map_sha256'])
        for name, pin in reader['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
            self.assertEqual(v.digest(v.safe_path(name).read_bytes()), pin)
        for name, change in reader['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_watch_receipt_reader(name, reader)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), reader['baseline_source_map_sha256'])
        watch = v.watch_actor_ack_delta()
        self.assertIs(watch['production_effect_authorized'], False)
        self.assertIs(watch['migration_authorized'], False)
        self.assertEqual(v.source_map_digest(current), watch['effective_source_map_sha256'])
        for name, pin in watch['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
            self.assertEqual(v.digest(v.read_before_watch_receipt_reader(name)), pin)
        for name, change in watch['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_watch_actor_ack(name, watch)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), watch['baseline_source_map_sha256'])
        forward = v.apple_project_intake_delta()
        self.assertIs(forward['production_effect_authorized'], False)
        self.assertIs(forward['migration_authorized'], False)
        self.assertEqual(v.source_map_digest(current), forward['effective_source_map_sha256'])
        for name, pin in forward['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
            self.assertEqual(v.digest(v.read_before_mobile_widget(name)), pin)
        for name, change in forward['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_intake_history_retention(name)), change['after'])
            self.assertEqual(v.digest(v.read_before_apple_project_intake(name)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), forward['baseline_source_map_sha256'])
        integrated = v.integrated_five_push_delta()
        self.assertIs(integrated['production_effect_authorized'], False)
        self.assertIs(integrated['migration_authorized'], False)
        self.assertEqual(v.source_map_digest(current), integrated['effective_source_map_sha256'])
        for name, pin in integrated['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
            self.assertEqual(v.digest(v.read_before_apple_project_intake(name)), pin)
        for name, change in integrated['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_apple_project_intake(name)), change['after'])
            self.assertEqual(v.digest(v.read_before_integrated_five_push(name)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), integrated['baseline_source_map_sha256'])
        shared_alert = v.shared_alert_provider_delta()
        mac_profile = v.ordinary_mac_mini_profile_delta()
        retired = v.ordinary_mac_exception_retirement_delta()
        self.assertIs(retired['production_effect_authorized'], False)
        self.assertEqual(v.source_map_digest(current), retired['effective_source_map_sha256'])
        for name, change in retired['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_integrated_five_push(name)), change['after'])
            self.assertEqual(v.digest(v.read_before_ordinary_mac_exception_retirement(name)), change['before'])
            current[name] = change['before']
        self.assertIs(mac_profile['production_effect_authorized'], False)
        self.assertEqual(v.source_map_digest(current), mac_profile['effective_source_map_sha256'])
        for name, change in mac_profile['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_ordinary_mac_exception_retirement(name)), change['after'])
            self.assertEqual(v.digest(v.read_before_ordinary_mac_mini_profile(name)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), shared_alert['effective_source_map_sha256'])
        for name, change in shared_alert['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_shared_alert_provider(name)), change['before'])
            current[name] = change['before']
        for name, pin in shared_alert['source_additions'].items():
            self.assertEqual(current.pop(name), pin)
            self.assertEqual(v.digest(v.read_before_ordinary_mac_mini_profile(name)), pin)
        action_refresh = v.workflow_action_dependency_delta()
        self.assertEqual(action_refresh['baseline_source_map_sha256'], renewal['effective_source_map_sha256'])
        self.assertEqual(v.source_map_digest(current), action_refresh['effective_source_map_sha256'])
        for name, change in action_refresh['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_workflow_pin_refresh(name)), change['before'])
            current[name] = change['before']
        self.assertEqual(v.source_map_digest(current), renewal['effective_source_map_sha256'])
        for name, change in renewal['changes'].items():
            self.assertEqual(current[name], change['after'])
            current[name] = change['before']
        for name in renewal['source_additions']:
            del current[name]
        self.assertEqual(v.source_map_digest(current), refresh['effective_source_map_sha256'])
        previous = dict(current)
        for name, change in refresh['changes'].items():
            self.assertEqual(current[name], change['after'])
            self.assertEqual(v.digest(v.read_before_runtime_dependency_lower_chain(name)), change['before'])
            previous[name] = change['before']
        expiry = v.paired_transport_expiry_delta()
        self.assertIs(expiry['production_effect_authorized'], False)
        self.assertEqual(expiry['baseline_source_map_sha256'], redirect['effective_source_map_sha256'])
        self.assertEqual(v.source_map_digest(previous), expiry['effective_source_map_sha256'])
        name = v.PAIRED_TRANSPORT_EXPIRY_SOURCE
        self.assertEqual(v.digest(v.read_before_paired_transport_expiry(name)), expiry['changes'][name]['before'])
        self.assertEqual(v.digest(v.read_before_ordinary_apple_push_production('src/apns.ts')),
                         delta['changes']['src/apns.ts']['before'])
        changed = copy.deepcopy(self.plan)
        changed['reference_hashes']['deployment/apple-push-production.json'] = '0' * 64
        self.rejects(changed)

    def test_latest_dependency_refresh_keeps_qualification_closed_and_exact(self):
        delta = v.runtime_dependency_lower_chain_delta()
        self.assertIs(delta['production_effect_authorized'], False)
        result = v.validate(self.plan)
        self.assertIs(result['activation_allowed'], False)
        self.assertEqual(result['open_gate_count'], 22)
        promoted = {**delta, 'production_effect_authorized': True}
        self.rejects_changed_proof(v.RUNTIME_DEPENDENCY_LOWER_CHAIN_PATH, promoted)
        changed = copy.deepcopy(delta)
        changed['changes']['unreviewed-path'] = {'before': 'a' * 64, 'after': 'b' * 64}
        self.rejects_changed_proof(v.RUNTIME_DEPENDENCY_LOWER_CHAIN_PATH, changed)

    def test_workflow_action_refresh_keeps_qualification_closed_and_exact(self):
        delta = v.workflow_action_dependency_delta()
        self.assertIs(delta['production_effect_authorized'], False)
        result = v.validate(self.plan)
        self.assertIs(result['activation_allowed'], False)
        self.assertEqual(result['open_gate_count'], 22)
        promoted = {**delta, 'production_effect_authorized': True}
        self.rejects_changed_proof(v.WORKFLOW_ACTION_DEPENDENCY_PATH, promoted)
        changed = copy.deepcopy(delta)
        changed['changes']['unreviewed-path'] = {'before': 'a' * 64, 'after': 'b' * 64}
        self.rejects_changed_proof(v.WORKFLOW_ACTION_DEPENDENCY_PATH, changed)

    def test_shared_alert_provider_refresh_does_not_authorize_production(self):
        delta = v.shared_alert_provider_delta()
        self.assertIs(delta['production_effect_authorized'], False)
        result = v.validate(self.plan)
        self.assertIs(result['activation_allowed'], False)
        self.assertEqual(result['open_gate_count'], 22)
        promoted = {**delta, 'production_effect_authorized': True}
        self.rejects_changed_proof(v.SHARED_ALERT_PROVIDER_PATH, promoted)
        changed = copy.deepcopy(delta)
        changed['changes']['unreviewed-path'] = {'before': 'a' * 64, 'after': 'b' * 64}
        self.rejects_changed_proof(v.SHARED_ALERT_PROVIDER_PATH, changed)

    def test_artifact_profile_enables_only_scoped_macos_development_over_historical_policy(self):
        name = 'deployment/apple-push-production.json'
        historical = v.read_before_shared_alert_provider(name)
        profile = v.decode(historical)
        self.assertEqual(v.digest(historical), v.ordinary_apple_push_production_delta()['reference_additions'][name])
        self.assertNotIn('ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED', profile['vars'])
        profile['vars']['ORDINARY_MACOS_DEVELOPMENT_PUSH_ENABLED'] = '1'
        self.assertEqual(v.decode(v.read_before_mobile_project_release(name)), profile)
        policies = v.decode(v.safe_path('deployment/host-wake/approved-project-release-controllers.json').read_bytes())
        self.assertEqual(set(policies['scopes']), {'mobile', 'paired-watch-moments', 'mac'})
        authority, = {entry['authority'] for entry in policies['scopes'].values()}
        self.assertRegex(authority, r'^[0-9a-f]{64}$')
        profile['vars']['PROJECT_RELEASE_CATALOG_AUTHORITY'] = authority
        self.assertEqual(v.decode(v.safe_path(name).read_bytes()), profile)
        self.assertEqual(self.plan['reference_hashes'][name], v.digest(v.safe_path(name).read_bytes()))
        self.assertIs(v.validate(self.plan)['activation_allowed'], False)

    def test_portable_moments_runtime_retains_historical_bytes_and_rejects_tampering(self):
        delta = v.portable_moments_runtime_delta()
        name = v.PORTABLE_MOMENTS_RUNTIME_SOURCE
        previous = v.read_before_portable_moments_runtime(name)
        self.assertEqual(v.digest(previous), delta['changes'][name]['before'])
        self.assertEqual(v.digest(previous), v.ordinary_activitykit_runtime_delta()['changes'][name]['after'])
        self.assertEqual(delta['baseline_source_map_sha256'], v.ORDINARY_HOST_WAKE_RUNTIME_MAP)
        self.assertIs(delta['production_effect_authorized'], False)
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'tampered'
            for name in {name, v.PORTABLE_MOMENTS_RUNTIME_PATH} | v.PORTABLE_MOMENTS_RUNTIME_ADDITIONS | v.PORTABLE_MOMENTS_RUNTIME_REFERENCES:
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_ordinary_alert_runtime_retains_portable_moments_bytes_and_rejects_tampering(self):
        delta = v.ordinary_alert_runtime_delta()
        name = v.ORDINARY_ALERT_RUNTIME_SOURCE
        previous = v.read_before_ordinary_alert_runtime(name)
        self.assertEqual(v.digest(previous), delta['changes'][name]['before'])
        self.assertEqual(v.digest(previous), v.portable_moments_runtime_delta()['changes'][name]['after'])
        self.assertIs(delta['production_effect_authorized'], False)
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'tampered'
            for name in {name, v.ORDINARY_ALERT_RUNTIME_PATH} | v.ORDINARY_ALERT_RUNTIME_ADDITIONS | v.ORDINARY_ALERT_RUNTIME_REFERENCES:
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_recipient_rotation_retains_the_original_alert_runtime_source(self):
        delta = v.ordinary_alert_rotation_delta()
        name = v.ORDINARY_ALERT_ROTATION_SOURCE
        previous = v.read_before_ordinary_alert_rotation(name)
        self.assertEqual(v.digest(previous), delta['changes'][name]['before'])
        self.assertEqual(v.digest(previous), v.ordinary_alert_runtime_delta()['source_additions'][name])
        self.assertIs(delta['production_effect_authorized'], False)
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'tampered'
            for name in {name, v.ORDINARY_ALERT_ROTATION_PATH} | v.ORDINARY_ALERT_ROTATION_REFERENCES:
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_origin_enforcement_replays_the_old_host_wake_source_and_remains_unapproved(self):
        delta = v.ordinary_host_wake_origin_delta()
        earlier = v.ordinary_host_wake_runtime_delta()['source_additions']
        for name in v.ORDINARY_HOST_WAKE_ORIGIN_CHANGES:
            self.assertEqual(v.digest(v.read_before_ordinary_host_wake_origin(name)), earlier[name])
        self.assertIs(delta['production_effect_authorized'], False)
        safe_path = v.safe_path
        paths = {v.ORDINARY_HOST_WAKE_ORIGIN_PATH} | v.ORDINARY_HOST_WAKE_ORIGIN_CHANGES
        paths |= v.ORDINARY_HOST_WAKE_ORIGIN_ADDITIONS | v.ORDINARY_HOST_WAKE_ORIGIN_REFERENCES
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'tampered'
            for name in paths:
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_target_policy_preserves_origin_source_and_keeps_activation_closed(self):
        delta = v.ordinary_host_wake_target_policy_delta()
        origin = v.ordinary_host_wake_origin_delta()['changes']
        earlier = {**v.neutral_paired_runtime_delta()['source_additions'],
                   **v.ordinary_host_wake_runtime_delta()['source_additions']}
        for name in v.ORDINARY_HOST_WAKE_TARGET_POLICY_CHANGES:
            previous = v.digest(v.read_before_ordinary_host_wake_target_policy(name))
            self.assertEqual(previous, delta['changes'][name]['before'])
            self.assertEqual(previous, origin[name]['after'] if name in origin else earlier[name])
        self.assertIs(delta['production_effect_authorized'], False)

    def test_ordinary_alert_delivery_retains_the_original_portable_moments_sources(self):
        delta = v.ordinary_alert_delivery_delta()
        portable_inputs = v.portable_moments_runtime_delta()['source_additions']
        for name in v.ORDINARY_ALERT_DELIVERY_SOURCES:
            previous = v.read_before_ordinary_alert_delivery(name)
            self.assertEqual(v.digest(previous), delta['changes'][name]['before'])
            self.assertEqual(v.digest(previous), portable_inputs[name])
        self.assertIs(delta['production_effect_authorized'], False)
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'tampered'
            for name in {v.ORDINARY_ALERT_DELIVERY_PATH} | v.ORDINARY_ALERT_DELIVERY_SOURCES | v.ORDINARY_ALERT_DELIVERY_ADDITIONS:
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_recipient_reacquisition_retains_the_original_rotation_source(self):
        delta = v.ordinary_alert_reacquisition_delta()
        name = v.ORDINARY_ALERT_REACQUISITION_SOURCE
        previous = v.read_before_ordinary_alert_reacquisition(name)
        self.assertEqual(v.digest(previous), delta['changes'][name]['before'])
        self.assertEqual(v.digest(previous), v.ordinary_alert_rotation_delta()['changes'][name]['after'])
        self.assertIs(delta['production_effect_authorized'], False)
        safe_path = v.safe_path
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'tampered'
            for name in (name, v.ORDINARY_ALERT_REACQUISITION_PATH):
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_ordinary_ask_dj_outbound_replays_the_preexisting_api_and_consent(self):
        delta = v.ordinary_ask_dj_outbound_delta()
        for name, change in delta['changes'].items():
            self.assertEqual(v.digest(v.read_before_ordinary_ask_dj_outbound(name)), change['before'])
        self.assertEqual(delta['baseline_source_map_sha256'], v.ORDINARY_HOST_WAKE_TARGET_POLICY_MAP)
        self.assertIs(delta['production_effect_authorized'], False)
        safe_path = v.safe_path
        names = {v.ORDINARY_ASK_DJ_OUTBOUND_PATH} | v.ORDINARY_ASK_DJ_OUTBOUND_CHANGES
        names |= v.ORDINARY_ASK_DJ_OUTBOUND_ADDITIONS | v.ORDINARY_ASK_DJ_OUTBOUND_REFERENCES
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'tampered'
            for name in names:
                candidate.write_bytes((v.ROOT / name).read_bytes() + b'\n')
                with self.subTest(source=name), patch.object(v, 'safe_path', side_effect=lambda path: candidate if path == name else safe_path(path)):
                    self.rejects(self.plan)

    def test_dependency_refresh_rejects_scope_history_and_source_forgery(self):
        original = v.pinned_working_proof(v.DEPENDENCY_DELTA_PATH, v.DEPENDENCY_DELTA_SHA256)
        for mutation in ('base', 'baseline', 'effective', 'extra-source', 'before', 'after',
                         'installed-extra', 'installed-before', 'installed-after',
                         'reference-extra', 'reference-before', 'addition-extra',
                         'activation', 'effect', 'scope'):
            proof = copy.deepcopy(original)
            if mutation == 'base': proof['base_source'] = 'f' * 40
            elif mutation == 'baseline': proof['baseline_source_map_sha256'] = 'f' * 64
            elif mutation == 'effective': proof['effective_source_map_sha256'] = 'f' * 64
            elif mutation == 'extra-source': proof['source_changes']['src/index.ts'] = {'before': 'a'*64, 'after': 'b'*64}
            elif mutation in ('before', 'after'): proof['source_changes']['package-lock.json'][mutation] = 'f' * 64
            elif mutation == 'installed-extra': proof['installed_changes']['node_modules/asn1js/build/index.js'] = {'before': 'a'*64, 'after': 'b'*64}
            elif mutation.startswith('installed-'): proof['installed_changes']['node_modules/pkijs/build/index.js'][mutation.split('-')[1]] = 'f' * 64
            elif mutation == 'reference-extra': proof['reference_changes']['API_CONTRACT.md'] = {'before': 'a'*64, 'after': 'b'*64}
            elif mutation == 'reference-before': proof['reference_changes']['THIRD_PARTY_NOTICES.md']['before'] = 'f' * 64
            elif mutation == 'addition-extra': proof['reference_additions']['unreviewed.json'] = 'f' * 64
            elif mutation == 'activation': proof['public_activation_allowed'] = True
            elif mutation == 'effect': proof['production_effect_authorized'] = True
            else: proof['scope'] = 'ACTIVATION'
            with self.subTest(mutation=mutation):
                self.rejects_changed_proof(v.DEPENDENCY_DELTA_PATH, proof)

    def test_mount_delta_is_four_exact_paths_not_effect_authority(self):
        proof = v.pinned_working_proof(v.MOUNT_DELTA_PATH, v.MOUNT_DELTA_SHA256)
        self.assertEqual(len(proof['changes']), 4)
        self.assertTrue(proof['private_http_mount_selected'])
        self.assertFalse(proof['production_effect_authorized'])

    def test_mount_delta_cannot_grant_production_effect(self):
        proof = v.pinned_working_proof(v.MOUNT_DELTA_PATH, v.MOUNT_DELTA_SHA256)
        proof['production_effect_authorized'] = True
        self.rejects_changed_proof(v.MOUNT_DELTA_PATH, proof)

    def test_mount_delta_cannot_add_unreviewed_source(self):
        proof = v.pinned_working_proof(v.MOUNT_DELTA_PATH, v.MOUNT_DELTA_SHA256)
        proof['changes']['unreviewed.ts'] = {'before': None, 'after':'f'*64}
        self.rejects_changed_proof(v.MOUNT_DELTA_PATH, proof)

    def test_mount_delta_cannot_rewrite_prior_category_map(self):
        proof = v.pinned_working_proof(v.MOUNT_DELTA_PATH, v.MOUNT_DELTA_SHA256)
        proof['baseline_source_map_sha256'] = 'f'*64
        self.rejects_changed_proof(v.MOUNT_DELTA_PATH, proof)

    def test_category_delta_preserves_prior_ci_and_runtime_maps(self):
        self.assertEqual(len(v.baseline_before_native_category()[0]), 144)
        proof = v.pinned_working_proof(v.CATEGORY_DELTA_PATH, v.CATEGORY_DELTA_SHA256)
        self.assertEqual(len(proof['changes']), 5)
        self.assertFalse(proof['public_activation_allowed'])

    def test_category_delta_cannot_authorize_activation(self):
        proof = v.pinned_working_proof(v.CATEGORY_DELTA_PATH, v.CATEGORY_DELTA_SHA256)
        proof['public_activation_allowed'] = True
        self.rejects_changed_proof(v.CATEGORY_DELTA_PATH, proof)

    def test_category_delta_cannot_rewrite_the_prior_source(self):
        proof = v.pinned_working_proof(v.CATEGORY_DELTA_PATH, v.CATEGORY_DELTA_SHA256)
        proof['baseline_source_map_sha256'] = 'f' * 64
        self.rejects_changed_proof(v.CATEGORY_DELTA_PATH, proof)

    def test_category_delta_cannot_add_unlisted_runtime(self):
        proof = v.pinned_working_proof(v.CATEGORY_DELTA_PATH, v.CATEGORY_DELTA_SHA256)
        proof['changes']['unreviewed.ts'] = {'before': None, 'after': 'f' * 64}
        self.rejects_changed_proof(v.CATEGORY_DELTA_PATH, proof)

    def test_retention_delta_cannot_authorize_activation(self):
        value = v.pinned_working_proof(v.RETENTION_DELTA_PATH, v.RETENTION_DELTA_SHA256)
        value['public_activation_allowed'] = True
        self.rejects_changed_proof(v.RETENTION_DELTA_PATH, value)

    def test_retention_delta_cannot_replace_a_historical_source(self):
        value = v.pinned_working_proof(v.RETENTION_DELTA_PATH, v.RETENTION_DELTA_SHA256)
        value['changes']['.github/workflows/ci-cd.yml']['before'] = 'f' * 64
        self.rejects_changed_proof(v.RETENTION_DELTA_PATH, value)

    def test_retention_delta_is_exact_not_an_extra_source_allowlist(self):
        value = v.pinned_working_proof(v.RETENTION_DELTA_PATH, v.RETENTION_DELTA_SHA256)
        value['changes']['src/index.ts'] = {'before': 'a' * 64, 'after': 'b' * 64}
        self.rejects_changed_proof(v.RETENTION_DELTA_PATH, value)

    def test_retention_delta_cannot_omit_its_cleanup_implementation(self):
        value = v.pinned_working_proof(v.RETENTION_DELTA_PATH, v.RETENTION_DELTA_SHA256)
        del value['changes']['scripts/cleanup_workflow_runs.py']
        self.rejects_changed_proof(v.RETENTION_DELTA_PATH, value)

    def test_qualification_workflow_metadata_is_not_an_activation_or_runtime_override(self):
        sources, refs = v.baseline_before_receiving_root()
        maps = [v.decode((v.ROOT / name).read_bytes())[field]
                for name, _pin, field, _count, _scope in v.DELTA_PROOFS]
        historical = v.merge_sources(maps[0], maps[2], maps[1], with_closed_issuer=True)
        changed = {name for name, pin in historical.items()
                   if not name.startswith('node_modules/') and sources[name] != pin}
        self.assertEqual(changed, {v.WORKFLOW_DELTA_SOURCE})
        self.assertEqual(refs[v.WORKFLOW_DELTA_PATH], v.WORKFLOW_DELTA_SHA256)
        result = v.validate(self.plan)
        self.assertEqual(set(result['qualification_workflow_delta']), {v.WORKFLOW_DELTA_SOURCE})
        self.assertEqual(result['open_gate_count'], 22)
        self.assertFalse(result['activation_allowed'])

    def test_delta_missing_extra_noop_and_foreign_source_rejected(self):
        for mutation in ('missing', 'extra', 'noop', 'before', 'after', 'map',
                         'baseline-map', 'baseline-sha', 'unknown-field', 'proof-path'):
            with self.subTest(mutation=mutation):
                delta = self.delta()
                name = next(iter(delta['changes']))
                if mutation == 'missing':
                    del delta['changes'][name]
                elif mutation == 'extra':
                    delta['changes']['src/foreign-source.ts'] = delta['changes'][name]
                elif mutation == 'noop':
                    delta['changes'][name]['after'] = delta['changes'][name]['before']
                elif mutation == 'before':
                    delta['changes'][name]['before'] = 'f' * 64
                elif mutation == 'after':
                    delta['changes'][name]['after'] = 'f' * 64
                elif mutation == 'map':
                    delta['effective_source_map_sha256'] = 'f' * 64
                elif mutation == 'baseline-map':
                    delta['baseline_source_map_sha256'] = 'f' * 64
                elif mutation == 'baseline-sha':
                    delta['baseline_source_sha'] = 'f' * 40
                elif mutation == 'unknown-field':
                    delta['changes'][name]['grant'] = True
                else:
                    delta['proofs']['shared']['path'] = 'src/index.ts'
                self.rejects_changed_proof(v.DELTA_PATH, delta)

    def test_each_new_proof_and_delta_raw_hash_is_mandatory(self):
        original = Path.read_bytes
        for name in (v.DELTA_PATH, *(record[0] for record in v.DELTA_PROOFS),
                         *v.CLOSED_RECEIVING_MAP_CHANGES, v.CLOSED_RECEIVING_DELTA_PATH,
                         v.CLOSED_RECEIVING_PRODUCT_PATH, v.CLOSED_PRODUCTION_BINDINGS_DELTA_PATH):
            with self.subTest(name=name):
                def changed(path):
                    return b'{}' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_new_complete_proofs_cannot_conflict_with_exact_effective_map(self):
        for name, _pin, field, _count, _scope in v.DELTA_PROOFS:
            proof = v.decode((v.ROOT / name).read_bytes())
            path = next(iter(proof[field]))
            proof[field][path] = 'f' * 64
            self.rejects_changed_proof(name, proof)

    def test_new_root_installed_dependency_set_and_hashes_stay_exact(self):
        name, _pin, field, _count, _scope = v.DELTA_PROOFS[1]
        for mutation in ('hash', 'path', 'escape'):
            with self.subTest(mutation=mutation):
                proof = v.decode((v.ROOT / name).read_bytes())
                key = next(key for key in proof[field] if key.startswith('node_modules/'))
                if mutation == 'hash':
                    proof[field][key] = 'f' * 64
                else:
                    new = 'node_modules/other.js' if mutation == 'path' else 'node_modules/../escape'
                    proof[field][new] = proof[field].pop(key)
                self.rejects_changed_proof(name, proof)

    def test_org_governance_proof_and_each_input_are_pinned(self):
        original = Path.read_bytes
        for name in (v.ORG_GOVERNANCE_DELTA_PATH, *v.ORG_GOVERNANCE_SOURCES,
                     *v.ORG_GOVERNANCE_REFERENCES):
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_core_governance_transition_proof_and_each_input_are_pinned(self):
        original = Path.read_bytes
        names = (v.CORE_GOVERNANCE_TRANSITION_PATH, *v.CORE_GOVERNANCE_WORKFLOWS,
                 *v.CORE_GOVERNANCE_REFERENCES, *v.CORE_GOVERNANCE_AUXILIARY)
        for name in names:
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_api_core_identity_delta_and_each_reference_are_pinned(self):
        original = Path.read_bytes
        for name in (v.API_CORE_IDENTITY_DELTA_PATH, *v.API_CORE_IDENTITY_REFERENCES):
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_api_org_release_delta_and_each_reference_are_pinned(self):
        original = Path.read_bytes
        for name in (v.API_ORG_RELEASE_DELTA_PATH, *v.API_CORE_IDENTITY_REFERENCES):
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_api_org_core_authority_delta_and_each_workflow_are_pinned(self):
        original = Path.read_bytes
        for name in (v.API_ORG_CORE_AUTHORITY_DELTA_PATH, *v.API_CORE_IDENTITY_REFERENCES):
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_api_shared_governance_delta_and_each_source_are_pinned(self):
        original = Path.read_bytes
        for name in (v.API_SHARED_GOVERNANCE_DELTA_PATH, *v.API_SHARED_GOVERNANCE_WORKFLOWS, *v.API_SHARED_GOVERNANCE_MANIFESTS):
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_api_governance_summary_delta_and_each_source_are_pinned(self):
        original = Path.read_bytes
        for name in (v.API_GOVERNANCE_SUMMARY_DELTA_PATH, *v.API_SHARED_GOVERNANCE_WORKFLOWS, *v.API_SHARED_GOVERNANCE_MANIFESTS):
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_api_guard_reference_delta_and_each_source_are_pinned(self):
        original = Path.read_bytes
        for name in (v.API_GUARD_REFERENCE_DELTA_PATH, 'scripts/check_reusable_workflow_refs.sh', *v.API_GUARD_MANIFESTS):
            with self.subTest(name=name):
                def changed(path):
                    return b'changed' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_core_governance_transition_is_not_activation_authority(self):
        plan = copy.deepcopy(self.plan)
        plan['activation_allowed'] = True
        self.rejects(plan)

    def test_each_current_delta_source_byte_is_verified(self):
        original = Path.read_bytes
        for name in v.DELTA_SOURCES | v.DELTA_ADDITIONS | v.CLOSED_PRODUCTION_BINDINGS_SOURCES:
            with self.subTest(name=name):
                def changed(path):
                    return b'changed source' if path == v.ROOT / name else original(path)
                with patch.object(Path, 'read_bytes', changed):
                    self.rejects(self.plan)

    def test_closed_issuer_additions_are_exact_and_cannot_overwrite_baseline(self):
        delta = self.delta()
        for name in v.DELTA_ADDITIONS:
            self.assertNotIn(name, v.immutable_baseline()[0])
            self.assertIsNone(delta['changes'][name]['before'])
            for mutation in ('before', 'missing', 'unknown'):
                changed = copy.deepcopy(delta)
                if mutation == 'before':
                    changed['changes'][name]['before'] = 'f' * 64
                elif mutation == 'missing':
                    del changed['changes'][name]
                else:
                    changed['changes'][name]['grant'] = True
                self.rejects_changed_proof(v.DELTA_PATH, changed)
        self.assertEqual(len(v.baseline_before_receiving_root()[0]), 119)
        self.assertEqual(len(v.baseline_before_ci_retention()[0]), 142)
        self.assertEqual(len(v.baseline_before_dependency_refresh()[0]), 144)
        later_sources = (
            v.NATIVE_WIDGET_ADDITIONS | v.UNIQUE_APPLE_ADDITIONS | v.NEUTRAL_PAIRED_RUNTIME_ADDITIONS
            | v.ORDINARY_ACTIVITYKIT_RUNTIME_ADDITIONS | v.ORDINARY_HOST_WAKE_RUNTIME_ADDITIONS
            | v.PORTABLE_MOMENTS_RUNTIME_ADDITIONS | v.ORDINARY_ALERT_RUNTIME_ADDITIONS
            | v.ORDINARY_HOST_WAKE_ORIGIN_ADDITIONS | v.ORDINARY_ALERT_DELIVERY_ADDITIONS
            | v.ORDINARY_ASK_DJ_OUTBOUND_ADDITIONS
            | v.ORDINARY_APPLE_PUSH_PRODUCTION_INPUTS['source_additions']
            | v.APPLE_PUSH_WORKER_REDIRECT_INPUTS['source_additions']
            | v.PAIRED_TRANSPORT_RENEWAL_ADDITIONS | v.SHARED_ALERT_PROVIDER_INPUTS['source_additions']
            | v.integrated_five_push_delta()['source_additions'].keys()
            | v.apple_project_intake_delta()['source_additions'].keys()
            | v.watch_actor_ack_delta()['source_additions'].keys()
            | v.watch_receipt_reader_delta()['source_additions'].keys()
            | v.broker_custody_delta()['source_additions'].keys()
            | v.native_push_diagnostics_delta()['source_additions'].keys()
            | v.apple_push_continuity_delta()['source_additions'].keys()
        )
        self.assertEqual(len(self.plan['source_hashes'].keys() - later_sources), 148)
        for name in v.DELTA_SOURCES:
            changed = copy.deepcopy(delta)
            changed['changes'][name]['before'] = None
            self.rejects_changed_proof(v.DELTA_PATH, changed)

    def test_new_graph_cannot_be_used_as_historical_baseline(self):
        maps = [v.decode((v.ROOT / name).read_bytes())[field]
                for name, _pin, field, _count, _scope in v.DELTA_PROOFS]
        with self.assertRaises(ValueError):
            v.merge_sources(maps[0], maps[2], maps[1])
        self.assertEqual(len(v.merge_sources(maps[0], maps[2], maps[1],
                                       with_closed_issuer=True)), 119)

    def test_git_cannot_lazy_fetch_or_prompt(self):
        with patch.object(v.subprocess, 'run') as run:
            run.return_value.stdout = b'{}'
            self.assertEqual(v.blob('wrangler.jsonc'), b'{}')
            env = run.call_args.kwargs['env']
            self.assertEqual(env['GIT_NO_LAZY_FETCH'], '1')
            self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')
            self.assertEqual(env['GIT_OPTIONAL_LOCKS'], '0')
            self.assertEqual(env['GIT_NO_REPLACE_OBJECTS'], '1')
            self.assertNotIn('GIT_DIR', env)

    def test_missing_local_blob_fails_closed(self):
        with self.assertRaises(subprocess.CalledProcessError):
            v.blob('docs/rendezvous/definitely-missing-preparation-blob.json')

    def test_no_self_authorization(self):
        for key, value in [('activation_allowed', True), ('status', 'APPROVED'),
                           ('approval', {'state': 'APPROVED'}), ('central_manifest_id', 'release-example'),
                           ('artifact_id', 123), ('artifact_sha256', 'a' * 64),
                           ('public_entrypoint', 'src/index.ts')]:
            with self.subTest(key=key):
                p = copy.deepcopy(self.plan)
                p[key] = value
                self.rejects(p)

    def test_no_gate_promotion_or_omission(self):
        for state in ('PASS', 'QUALIFIED', None):
            p = copy.deepcopy(self.plan)
            p['gates']['trusted_cf_ip_provenance'] = state
            self.rejects(p)
        del self.plan['gates']['joint_contract_freeze']
        self.rejects(self.plan)

    def test_foreign_source_cannot_define_own_truth(self):
        self.plan['supplying_source_sha'] = 'f' * 40
        self.plan['source_hashes'] = {}
        self.rejects(self.plan)

    def test_own_baseline_pin_cannot_be_replaced(self):
        with patch.object(v, 'blob', return_value=b'{"source_sha256":{}}'):
            self.rejects(self.plan)

    def test_source_hash_forgery(self):
        name = next(iter(self.plan['source_hashes']))
        self.plan['source_hashes'][name] = 'a' * 64
        self.rejects(self.plan)

    def test_reference_drift(self):
        self.plan['reference_hashes']['wrangler.jsonc'] = 'b' * 64
        self.rejects(self.plan)

    def proof_maps(self):
        return [v.decode(v.blob(name))[field] for name, _pin, field, _count, _scope in v.PROOFS]

    def test_all_three_immutable_proof_pins_enforced(self):
        original = v.blob
        for name, _pin, _field, _count, _scope in v.PROOFS:
            with self.subTest(proof=name), patch.object(v, 'blob', side_effect=lambda path: b'{}' if path == name else original(path)):
                self.rejects(self.plan)

    def test_cross_proof_hash_collision_rejected(self):
        maps = self.proof_maps()
        maps[1]['src/index.ts'] = 'f' * 64
        with self.assertRaises(ValueError):
            v.merge_sources(*maps)

    def test_exact_106_tracked_sources_and_32_explicit_dependency_inputs(self):
        maps = self.proof_maps()
        self.assertEqual(len(v.merge_sources(*maps)), 106)
        excluded = [path for path in maps[2] if path.startswith('node_modules/')]
        self.assertEqual(len(excluded), 32)
        value = maps[2].pop(excluded[0])
        maps[2]['untracked/dependency.js'] = value
        with self.assertRaises(ValueError):
            v.merge_sources(*maps)

    def test_excluded_dependency_path_cannot_escape(self):
        maps = self.proof_maps()
        name = next(path for path in maps[2] if path.startswith('node_modules/'))
        maps[2]['node_modules/../outside.js'] = maps[2].pop(name)
        with self.assertRaises(ValueError):
            v.merge_sources(*maps)

    def test_new_product_module_current_bytes_checked(self):
        original = Path.read_bytes
        def changed(path):
            return b'module drift' if path == v.ROOT / 'src/rendezvous/composition.ts' else original(path)
        with patch.object(Path, 'read_bytes', changed):
            self.rejects(self.plan)

    def test_proposed_configuration_cannot_select_deadline_or_revision(self):
        for name, value in [('ASSERTION_POLICY_EXPIRES_AT', 9999999999999),
                            ('ENROLLMENT_POLICY_REVISION', 'self-approved'),
                            ('REQUEST_POLICY_ENABLED', 'caller-selected'),
                            ('RECEIPT_ACTIVE_KEY', 'synthetic-test-value')]:
            with self.subTest(field=name):
                plan = copy.deepcopy(self.plan)
                plan['proposed_configuration'][name] = value
                self.rejects(plan)

    def test_current_checkout_drift(self):
        with patch.object(Path, 'read_bytes', return_value=b'changed working bytes'):
            self.rejects(self.plan)

    def test_software_and_legacy_bindings_rejected(self):
        for name in ('SOFTWARE_ENROLLMENT', 'RECEIPT_KEY_STORE', 'TRANSACTION_STATE'):
            p = copy.deepcopy(self.plan)
            p['bindings'][name] = 'SoftwareEnrollmentCoordinator'
            self.rejects(p)

    def test_missing_binding_and_wrong_class(self):
        p = copy.deepcopy(self.plan)
        del p['bindings']['REQUEST_ADMISSION']
        self.rejects(p)
        self.plan['bindings']['ENROLLMENT_COORDINATOR'] = 'AssertionKeyState'
        self.rejects(self.plan)

    def test_migration_cannot_claim_collision_checked(self):
        self.plan['migration']['status'] = 'QUALIFIED'
        self.rejects(self.plan)

    def test_unknown_fields_and_secret_values_rejected(self):
        self.plan['RECEIPT_ACTIVE_KEY'] = 'synthetic-test-value'
        self.rejects(self.plan)

    def test_unknown_nested_migration_field_rejected(self):
        self.plan['migration']['execute'] = True
        self.rejects(self.plan)

    def test_json_duplicate_and_nonfinite_rejected(self):
        for raw in (b'{"status":"NOT_AUTHORIZED","status":"APPROVED"}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.assertRaises(ValueError):
                v.decode(raw)

    def test_size_limit_rejected(self):
        with self.assertRaises(ValueError):
            v.decode(b' ' * (1024 * 1024 + 1))

    def test_lexical_path_escape_rejected(self):
        for name in ('/etc/passwd', '../outside', 'scripts/../outside', 'scripts//x', 'scripts\\x'):
            with self.assertRaises(ValueError):
                v.safe_path(name)

    def test_real_symlink_escape_rejected(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            (Path(root) / 'alias').symlink_to(outside, target_is_directory=True)
            with patch.object(v, 'ROOT', Path(root)):
                with self.assertRaises(ValueError):
                    v.safe_path('alias/payload')

    def test_cli_cannot_request_execute(self):
        result = subprocess.run(['python3', str(v.ROOT / 'scripts/validate_rendezvous_deployment_plan.py'), '--execute'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), {'status': 'PREPARATION_INVALID_NOT_AUTHORIZED', 'activation_allowed': False})
        self.assertEqual(result.stderr, '')

    def test_wrong_schema_type_not_coerced(self):
        self.plan['schema_version'] = True
        self.rejects(self.plan)

    def test_runtime_patch_cannot_change_an_unlisted_installed_input(self):
        path, pin, field, _, _ = v.DELTA_PROOFS[1]
        proof = v.pinned_working_proof(path, pin)
        name = next(name for name in proof[field]
                    if name.startswith('node_modules/')
                    and name not in v.INSTALLED_DEPENDENCY_DELTA)
        proof[field][name] = 'f' * 64
        self.rejects_changed_proof(path, proof)

    def test_runtime_patch_cannot_forge_the_original_installed_hash(self):
        changed = copy.deepcopy(v.INSTALLED_DEPENDENCY_DELTA)
        name = next(iter(changed))
        changed[name]['before'] = 'f' * 64
        with patch.object(v, 'INSTALLED_DEPENDENCY_DELTA', changed):
            self.rejects(self.plan)

    def test_major_graph_cannot_add_a_dependency_outside_reviewed_paths(self):
        changed = copy.deepcopy(v.INSTALLED_DEPENDENCY_DELTA)
        changed['node_modules/unreviewed/index.js'] = {'before': None, 'after': 'f' * 64}
        with patch.object(v, 'INSTALLED_DEPENDENCY_DELTA', changed):
            self.rejects(self.plan)

    def test_removed_major_graph_input_cannot_reappear_in_current_proof(self):
        path, pin, field, _, _ = v.DELTA_PROOFS[1]
        proof = v.pinned_working_proof(path, pin)
        name, change = next((name, change) for name, change in v.INSTALLED_DEPENDENCY_DELTA.items()
                            if change['after'] is None)
        proof[field][name] = change['before']
        self.rejects_changed_proof(path, proof)

    def test_added_major_graph_input_cannot_claim_an_original_hash(self):
        changed = copy.deepcopy(v.INSTALLED_DEPENDENCY_DELTA)
        name = next(name for name, change in changed.items() if change['before'] is None)
        changed[name]['before'] = 'f' * 64
        with patch.object(v, 'INSTALLED_DEPENDENCY_DELTA', changed):
            self.rejects(self.plan)

    def test_major_graph_input_cannot_be_removed_without_original_match(self):
        changed = copy.deepcopy(v.INSTALLED_DEPENDENCY_DELTA)
        name = next(name for name, change in changed.items() if change['after'] is None)
        changed[name]['before'] = 'f' * 64
        with patch.object(v, 'INSTALLED_DEPENDENCY_DELTA', changed):
            self.rejects(self.plan)

    def test_version_label_delta_cannot_replace_an_authority_reference(self):
        for mutation in ('unlisted', 'forged-original'):
            changed = copy.deepcopy(v.REFERENCE_DELTA)
            if mutation == 'unlisted':
                changed['wrangler.jsonc'] = {'before': self.plan['reference_hashes']['wrangler.jsonc'], 'after': 'f' * 64}
            else:
                changed['THIRD_PARTY_NOTICES.md']['before'] = 'f' * 64
            with patch.object(v, 'REFERENCE_DELTA', changed):
                self.rejects(self.plan)

    def test_prior_qualified_plan_does_not_cover_the_new_root(self):
        previous = copy.deepcopy(self.plan)
        previous['source_hashes'], previous['reference_hashes'] = v.baseline_before_receiving_root()
        for key in list(previous['source_provenance']):
            if key.startswith('closed_receiving_root_'):
                del previous['source_provenance'][key]
        self.rejects(previous)

    def test_closed_root_proof_cannot_grant_activation(self):
        proof = v.pinned_working_proof(v.CLOSED_RECEIVING_DELTA_PATH, v.CLOSED_RECEIVING_DELTA_SHA256)
        proof['public_activation_allowed'] = True
        self.rejects_changed_proof(v.CLOSED_RECEIVING_DELTA_PATH, proof)

    def test_closed_root_delta_cannot_expand_the_source_map(self):
        proof = v.pinned_working_proof(v.CLOSED_RECEIVING_DELTA_PATH, v.CLOSED_RECEIVING_DELTA_SHA256)
        proof['changes']['src/unreviewed.ts'] = {'before': None, 'after': 'f' * 64}
        self.rejects_changed_proof(v.CLOSED_RECEIVING_DELTA_PATH, proof)

    def test_closed_root_requires_all_observed_public_denials(self):
        proof = v.pinned_working_proof(v.CLOSED_RECEIVING_PRODUCT_PATH, v.CLOSED_RECEIVING_PRODUCT_SHA256)
        proof['closed_receiving_prefix_checks'] = 63
        self.rejects_changed_proof(v.CLOSED_RECEIVING_PRODUCT_PATH, proof)

    def test_closed_root_cannot_change_an_installed_dependency(self):
        proof = v.pinned_working_proof(v.CLOSED_RECEIVING_PRODUCT_PATH, v.CLOSED_RECEIVING_PRODUCT_SHA256)
        name = next(k for k in proof['source_hashes'] if k.startswith('node_modules/'))
        proof['source_hashes'][name] = 'f' * 64
        self.rejects_changed_proof(v.CLOSED_RECEIVING_PRODUCT_PATH, proof)


if __name__ == '__main__':
    unittest.main()

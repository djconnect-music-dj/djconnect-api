"""Synthetic trust-port fixtures. No production records, tokens or Apple proof."""

import base64
from dataclasses import replace
import io
import json
import unittest
from zipfile import ZipFile

from verified_iphone_release import (
    BUNDLE, IPAD_WORKFLOW_PATH, POLICY_ROUTE, RECEIVING_VERSION,
    REPOSITORY, REPOSITORY_ID, RELEASE_ENVIRONMENT, SCOPE_HASHES,
    WORKFLOW_PATH, CurrentLiveActivityConsent, ReleaseRejected, canonical,
    export_verified_ipad_mini_release_assignment, export_verified_iphone_release_assignment,
    prepare_verified_ipad_mini_policy, prepare_verified_iphone_policy, sha256,
    verify_protected_ipad_mini_release, verify_protected_iphone_release,
)


def zip_entry(filename, value):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr(filename, canonical(value))
    return buffer.getvalue()


def fixture(build="40562", conclusion="success", *, mini=False, signed_target=None, physical_overrides=None):
    run_id, run_attempt = 112233, 2
    relay_sha = "a" * 40
    root = f"repos/{REPOSITORY}"
    relay_device = "ipad" if mini else "iphone"
    physical_target = "ipad-mini" if mini else "iphone"
    manifest = f"release-apple-internal-4.1.0-{build}-{physical_target}"
    shared = {
        "candidate_sha": "b" * 40, "manifest_id": manifest, "artifact_id": "123",
        "artifact_sha256": "c" * 64,
    }
    payload = {
        **shared, "kind": f"apple_private_{physical_target.replace('-', '_')}_signed_host_v1",
        "repository": REPOSITORY, "relay_source_sha": relay_sha, "run_id": str(run_id),
        "run_attempt": str(run_attempt), "target_device": signed_target or physical_target, "signed_bundle_id": BUNDLE,
        "signed_bundle_version": "4.1.0", "signed_bundle_build": build,
        "signed_artifact_digest_format": "djconnect-signed-app-tree-v1",
        "signed_artifact_sha256": "d" * 64, "signed_provisioning_profile_sha256": "e" * 64,
        "signed_executable_sha256": "f" * 64, "aps_environment_entitlement": "development",
        "apns_environment": "sandbox", "app_attest_environment_entitlement": "development",
    }
    receipt = {"payload": payload, "signed_environment_receipt_sha256": sha256(canonical(payload))}
    deployment = {
        **shared, "kind": f"apple_private_{relay_device}_deployment", "target": "apple_private_device",
        "target_device": physical_target, "deployment_result": "DEPLOYED_PENDING_SMOKE",
    }
    if mini:
        deployment.update({key: payload[key] for key in (
            "repository", "run_id", "run_attempt", "relay_source_sha", "signed_artifact_sha256",
        )}, signed_environment_receipt_sha256=receipt["signed_environment_receipt_sha256"])
    deployment.update(physical_overrides or {})
    docs = {
        f"{root}/actions/runs/{run_id}": canonical({
            "id": run_id, "head_sha": relay_sha, "status": "completed", "conclusion": conclusion,
            "run_attempt": run_attempt, "path": IPAD_WORKFLOW_PATH if mini else WORKFLOW_PATH, "head_branch": "main",
            "event": "workflow_dispatch", "repository": {"id": REPOSITORY_ID},
            "head_repository": {"id": REPOSITORY_ID},
        }),
        f"{root}/environments/{RELEASE_ENVIRONMENT}": canonical({
            "name": RELEASE_ENVIRONMENT, "deployment_branch_policy": {
                "protected_branches": False, "custom_branch_policies": True,
            },
        }),
        f"{root}/environments/{RELEASE_ENVIRONMENT}/deployment-branch-policies": canonical({
            "total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}],
        }),
    }
    assets = [
        (456, f"apple-{relay_device}-signed-host-receipt", f"apple-{relay_device}-signed-host-{run_id}-{run_attempt}.json", receipt),
        (457, f"apple-{relay_device}-deployment-evidence", f"apple-{relay_device}-deployment-evidence.json", deployment),
    ]
    artifact_index = []
    for identifier, name, filename, document in assets:
        raw = zip_entry(filename, document)
        docs[f"{root}/actions/artifacts/{identifier}/zip"] = raw
        artifact_index.append({
            "id": identifier, "name": name, "expired": False, "size_in_bytes": len(raw),
            "digest": f"sha256:{sha256(raw)}", "workflow_run": {
                "id": run_id, "head_sha": relay_sha, "repository_id": REPOSITORY_ID,
                "head_repository_id": REPOSITORY_ID, "head_branch": "main",
            },
        })
    docs[f"{root}/actions/runs/{run_id}/artifacts?per_page=100"] = canonical(
        {"total_count": 2, "artifacts": artifact_index}
    )
    auth = {
        "version": RECEIVING_VERSION, "method": "POST",
        "route": "/v1/push/host-app-wake/operator/authorize", "action": "authorize",
        "authorization_id": "fixture-auth", "core_install_token_record_id": "fixture-bearer-record",
        "ha_install_id": "fixture-ha", "native_key_ref": "fixture-key-ref",
        "target": {"host_bundle_id": BUNDLE, "installation_id": "fixture-device-install"},
        "platform": "ipados" if mini else "ios", "apns_environment": "sandbox",
        "original_authorization_issued_at_ms": 1000, "original_authorization_expires_at_ms": 2000,
        **{key: "1" * 64 for key in SCOPE_HASHES},
    }
    consent = CurrentLiveActivityConsent(
        auth, 4, "fixture-purpose", 1900, base64.b64encode(bytes(32)).decode(),
        payload["signed_artifact_sha256"], receipt["signed_environment_receipt_sha256"],
    )
    return run_id, receipt, docs, consent


class VerifiedIpadMiniReleaseTests(unittest.TestCase):
    def test_requires_independent_same_run_mini_install_and_current_ipados_consent(self):
        run, receipt, docs, consent = fixture(mini=True)
        verified = verify_protected_ipad_mini_release(run, docs.__getitem__)
        self.assertEqual(verified.platform, "ipados")
        assignment = json.loads(export_verified_ipad_mini_release_assignment(run, docs.__getitem__))
        self.assertEqual(assignment["kind"], "verified_internal_ipad_mini_host_release")
        self.assertEqual(assignment["signed_environment_receipt_sha256"], receipt["signed_environment_receipt_sha256"])
        kwargs = dict(run_id=run, authorization_id="fixture-auth", operation_id="fixture-op",
                      read_release=docs.__getitem__, observe_utc_ms=lambda: 1200)
        policy = json.loads(prepare_verified_ipad_mini_policy(**kwargs, read_current_consent=lambda _: consent))
        self.assertEqual(policy["scope"]["platform"], "ipados")
        phone_consent = replace(consent, authorization={**consent.authorization, "platform": "ios"})
        with self.assertRaisesRegex(ReleaseRejected, "authority_mismatch"):
            prepare_verified_ipad_mini_policy(**kwargs, read_current_consent=lambda _: phone_consent)
        with self.assertRaises(ReleaseRejected):
            verify_protected_iphone_release(run, docs.__getitem__)

    def test_denies_iphone_other_ipad_stale_attempt_and_unmatched_signed_artifact(self):
        scenarios = [
            {},
            {"mini": True, "conclusion": "failure"},
            {"mini": True, "signed_target": "ipad-pro"},
            {"mini": True, "physical_overrides": {"target_device": "ipad-pro"}},
            {"mini": True, "physical_overrides": {"run_attempt": "1"}},
            {"mini": True, "physical_overrides": {"signed_artifact_sha256": "0" * 64}},
            {"mini": True, "physical_overrides": {"signed_environment_receipt_sha256": "0" * 64}},
        ]
        for options in scenarios:
            with self.subTest(options=options), self.assertRaises(ReleaseRejected):
                run, _, docs, _ = fixture(**options)
                verify_protected_ipad_mini_release(run, docs.__getitem__)


class VerifiedIphoneReleaseTests(unittest.TestCase):
    def test_future_build_uses_independently_verified_run_with_no_build_pin(self):
        for build in ("40562", "40640"):
            run, _, docs, entered = fixture(build)
            outcome = verify_protected_iphone_release(run, docs.__getitem__)
            self.assertEqual(outcome.build, build)
            policy = json.loads(prepare_verified_iphone_policy(
                run_id=run, authorization_id="fixture-auth", operation_id="fixture-op",
                read_release=docs.__getitem__, read_current_consent=lambda _: entered,
                observe_utc_ms=lambda: 1200,
            ))
            self.assertEqual(policy["route"], POLICY_ROUTE)
            self.assertEqual(policy["bundle_version"], build)
            self.assertEqual(policy["original_policy_expires_at_ms"], 1900)
            self.assertEqual(policy["scope"]["target"]["installation_id"], "fixture-device-install")
            self.assertEqual(policy["app_attest_environment"], "development")
            self.assertEqual(policy["scope"]["apns_environment"], "sandbox")

    def test_hash_only_receipt_cannot_replace_independently_downloaded_artifact(self):
        run, receipt, docs, _ = fixture()
        receipt["payload"]["signed_bundle_build"] = "99999"
        receipt["signed_environment_receipt_sha256"] = sha256(canonical(receipt["payload"]))
        docs[f"repos/{REPOSITORY}/actions/artifacts/456/zip"] = zip_entry(
            f"apple-iphone-signed-host-{run}-2.json", receipt
        )
        with self.assertRaisesRegex(ReleaseRejected, "artifact_digest_mismatch"):
            verify_protected_iphone_release(run, docs.__getitem__)

    def test_already_verified_zip_cannot_be_replayed_for_a_different_workflow_run(self):
        run, _, docs, _ = fixture()
        path = f"repos/{REPOSITORY}/actions/runs/{run}/artifacts?per_page=100"
        manifest = json.loads(docs[path])
        manifest["artifacts"][0]["workflow_run"]["id"] -= 1
        docs[path] = canonical(manifest)
        with self.assertRaisesRegex(ReleaseRejected, "untrusted_artifact_metadata"):
            verify_protected_iphone_release(run, docs.__getitem__)

    def test_signed_receipt_retained_from_failed_install_is_not_admitted(self):
        run, _, docs, _ = fixture(conclusion="failure")
        with self.assertRaisesRegex(ReleaseRejected, "untrusted_workflow_run"):
            verify_protected_iphone_release(run, docs.__getitem__)

    def test_required_independent_consent_refuses_boolean_missing_expired_or_wrong_scope(self):
        run, _, docs, consent = fixture()
        for observation, reason in (
            (True, "live_activity_consent_unavailable"),
            (None, "live_activity_consent_unavailable"),
            (replace(consent, original_expires_at_ms=1199), "live_activity_permission_expired"),
            (replace(consent, signed_artifact_sha256="0" * 64), "live_activity_device_or_signed_host_mismatch"),
            (replace(consent, authorization={**consent.authorization, "platform": "ipados"}),
             "live_activity_authority_mismatch"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ReleaseRejected, reason):
                prepare_verified_iphone_policy(
                    run_id=run, authorization_id="fixture-auth", operation_id="fixture-op",
                    read_release=docs.__getitem__, read_current_consent=lambda _: observation,
                    observe_utc_ms=lambda: 1200,
                )

    def test_original_cannot_expire_while_the_trusted_final_read_is_running(self):
        run, _, docs, consent = fixture()
        time_ms = 1200
        reads = 0

        def delayed_consent(_authorization_id):
            nonlocal reads, time_ms
            reads += 1
            if reads == 2:
                time_ms = consent.original_expires_at_ms
            return consent

        with self.assertRaisesRegex(ReleaseRejected, "live_activity_permission_expired"):
            prepare_verified_iphone_policy(
                run_id=run, authorization_id="fixture-auth", operation_id="fixture-op",
                read_release=docs.__getitem__, read_current_consent=delayed_consent,
                observe_utc_ms=lambda: time_ms,
            )
        self.assertEqual(reads, 2)

    def test_withdrawal_and_replacement_before_preparing_policy_are_fail_closed(self):
        run, _, docs, consent = fixture()
        for later in (None, replace(consent, revision=consent.revision + 1)):
            observations = iter((consent, later))
            with self.assertRaises(ReleaseRejected):
                prepare_verified_iphone_policy(
                    run_id=run, authorization_id="fixture-auth", operation_id="fixture-op",
                    read_release=docs.__getitem__, read_current_consent=lambda _: next(observations),
                    observe_utc_ms=lambda: 1200,
                )


if __name__ == "__main__":
    unittest.main()

class VerifiedReleaseAssignmentTests(unittest.TestCase):
    def test_assignment_keeps_both_protected_artifact_ids(self):
        run_id, _, docs, _ = fixture()
        assignment = json.loads(export_verified_iphone_release_assignment(run_id, docs.__getitem__))
        self.assertEqual(assignment["run_id"], str(run_id))
        self.assertNotEqual(assignment["signed_receipt_artifact_id"],
                            assignment["physical_deployment_artifact_id"])
        self.assertEqual(assignment["bundle_version"], "40562")
        self.assertEqual(assignment["apns_environment"], "sandbox")

"""Verify one reviewed Apple signing attempt against a disposable D1 catalog."""

import argparse
import os
from dataclasses import fields
from pathlib import Path
import subprocess
import sys

from project_release_actions_evidence import StableControllerPolicy
from project_release_catalog_writer import ApprovedProjectReleaseIntake, ingest_exact_project_release
from project_release_controller_authority import QualifiedControllerPolicy
from verified_iphone_release import ReleaseRejected, canonical, decode, fits, project_release_github_read, require, sha256


def load_approved_policy(raw, trusted_digest):
    require(fits(trusted_digest, r"[a-f0-9]{64}") and sha256(raw) == trusted_digest,
            "project_canary_policy_digest_mismatch")
    policy = decode(raw)
    require(set(policy) == {"controller", "authority"}, "project_canary_policy_invalid")
    controller = policy["controller"]
    require(isinstance(controller, dict) and set(controller) == {f.name for f in fields(QualifiedControllerPolicy)},
            "project_canary_policy_invalid")
    release = controller["release_policy"]
    require(isinstance(release, dict) and set(release) == {f.name for f in fields(StableControllerPolicy)}
            and isinstance(release["profiles"], list), "project_canary_policy_invalid")
    require(all(isinstance(controller[name], list) for name in
                ("expected_runner_labels", "expected_steps", "reviewed_tool_revisions"))
            and all(isinstance(pair, list) and len(pair) == 2 for pair in controller["reviewed_tool_revisions"]),
            "project_canary_policy_invalid")
    controller = QualifiedControllerPolicy(**(controller | {
        "release_policy": StableControllerPolicy(**(release | {"profiles": tuple(release["profiles"])})),
        "expected_runner_labels": tuple(controller["expected_runner_labels"]),
        "expected_steps": tuple(controller["expected_steps"]),
        "reviewed_tool_revisions": tuple(tuple(pair) for pair in controller["reviewed_tool_revisions"]),
    }))
    return ApprovedProjectReleaseIntake(controller, policy["authority"])


def disposable_d1_query(statement, params):
    # The Node subprocess only receives already verified catalog data. It has
    # no GitHub reader token, Cloudflare account, credential or remote DB port.
    env = {key: os.environ[key] for key in ("PATH", "TMPDIR", "SystemRoot") if key in os.environ}
    try:
        result = subprocess.run(
            ["node", str(Path(__file__).with_suffix(".mjs"))], cwd=Path(__file__).resolve().parents[2],
            input=canonical({"statement": statement, "params": params}), capture_output=True,
            check=True, timeout=60, env=env)
    except (OSError, subprocess.SubprocessError):
        raise ReleaseRejected("project_canary_d1_verification_failed") from None
    return decode(result.stdout)["results"]


def verify_attempt(approved, run, attempt, *, read=project_release_github_read):
    require(type(run) is int and run > 0 and type(attempt) is int and attempt > 0,
            "project_canary_invalid_coordinates")
    return ingest_exact_project_release(approved, run, attempt, read=read, query=disposable_d1_query)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approved-policy", required=True, type=Path)
    parser.add_argument("--approved-policy-sha256", required=True)
    parser.add_argument("--run", required=True, type=int)
    parser.add_argument("--attempt", required=True, type=int)
    args = parser.parse_args()
    try:
        with args.approved_policy.open("rb") as source:
            approved = load_approved_policy(source.read(131073), args.approved_policy_sha256)
        digests = verify_attempt(approved, args.run, args.attempt)
    except (ReleaseRejected, OSError):
        sys.exit("Project release catalog canary denied")
    print(canonical({"run": args.run, "attempt": args.attempt, "descriptor_digests": digests,
                     "production_write": False}).decode("ascii"))

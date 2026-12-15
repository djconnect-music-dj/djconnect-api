"""Publish one approved Apple signing attempt and independently read back its rows."""

import argparse
import os
from pathlib import Path
import sys

from project_release_writer_port import TRANSPORT_REJECTION_CATEGORIES, catalog_writer_port
from project_release_actions_evidence import (INTERNAL_NATIVE_WATCH_PROFILES, INTERNAL_PAIRED_WATCH_PROFILES,
                                              INTERNAL_WATCH_STACK_PROFILES,
                                              MAC_WIDGET_PROFILES, MOBILE_WIDGET_PROFILES)
from project_release_catalog_canary import load_approved_policy
from project_release_catalog_writer import ingest_exact_project_release
from verified_iphone_release import ReleaseRejected, canonical, decode, fits, project_release_github_read, require, sha256

APPROVED_PROFILES_BY_SCOPE = {
    "mobile": MOBILE_WIDGET_PROFILES,
    "paired-watch": INTERNAL_WATCH_STACK_PROFILES,
    "paired-watch-moments": INTERNAL_PAIRED_WATCH_PROFILES,
    "mac": MAC_WIDGET_PROFILES,
    "watch-moments": INTERNAL_NATIVE_WATCH_PROFILES,
}


def load_approved_registry(raw, trusted_digest, expected_authority):
    require(fits(trusted_digest, r"[a-f0-9]{64}") and len(raw) <= 131072 and sha256(raw) == trusted_digest,
            "project_release_catalog_registry_digest_mismatch")
    registry = decode(raw)
    require(set(registry) == {"version", "scopes"} and type(registry["version"]) is int
            and registry["version"] == 1 and isinstance(registry["scopes"], dict),
            "project_release_catalog_registry_invalid")
    entries = registry["scopes"]
    require(bool(entries) and set(entries) <= APPROVED_PROFILES_BY_SCOPE.keys()
            and fits(expected_authority, r"[a-f0-9]{64}"), "project_release_catalog_scope_unapproved")
    approved = {}
    for name, entry in entries.items():
        data = canonical(entry)
        candidate = load_approved_policy(data, sha256(data))
        require(candidate.authority == expected_authority
                and candidate.controller.release_policy.profiles == APPROVED_PROFILES_BY_SCOPE[name],
                "project_release_catalog_scope_policy_mismatch")
        approved[name] = candidate
    return approved


def load_approved_scope(raw, trusted_digest, scope, expected_authority):
    approved = load_approved_registry(raw, trusted_digest, expected_authority)
    require(scope in approved, "project_release_catalog_scope_unapproved")
    return approved[scope]


_READBACK = """
SELECT descriptor_digest FROM apple_project_push_releases
WHERE authority=?1 AND retired=0
 AND expires_at>CAST(unixepoch('subsec')*1000 AS INTEGER)
 AND descriptor_digest IN (SELECT value FROM json_each(?2))
 AND NOT EXISTS (
   SELECT 1 FROM apple_project_push_release_revoked_authorities WHERE authority=?1
 )
ORDER BY descriptor_digest
"""


def publish_attempt(approved, run, attempt, *, read, query):
    require(type(run) is int and run > 0 and type(attempt) is int and attempt > 0,
            "project_release_catalog_invalid_attempt")
    digests = ingest_exact_project_release(approved, run, attempt, read=read, query=query)
    actual = query(_READBACK, [approved.authority, canonical(digests).decode("ascii")])
    require(actual == [{"descriptor_digest": digest} for digest in digests],
            "project_release_catalog_readback_mismatch")
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approved-policies", required=True, type=Path)
    parser.add_argument("--scope", choices=APPROVED_PROFILES_BY_SCOPE)
    parser.add_argument("--catch-up", action="store_true")
    parser.add_argument("--run", type=int)
    parser.add_argument("--attempt", type=int)
    args = parser.parse_args()
    explicit = (args.scope, args.run, args.attempt)
    if not (args.catch_up and all(value is None for value in explicit)
            or not args.catch_up and all(value is not None for value in explicit)):
        parser.error("Provide either --catch-up or all exact attempt coordinates")
    try:
        # Keep the GitHub workload assertion credential out of Apple metadata subprocesses.
        issuer_url = os.environ.pop("ACTIONS_ID_TOKEN_REQUEST_URL", None)
        request_token = os.environ.pop("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None)
        require(os.environ.get("PROJECT_RELEASE_CATALOG_WRITE_ENABLED") == "1"
                and bool(os.environ.get("GH_TOKEN")), "project_release_catalog_write_disabled")
        with args.approved_policies.open("rb") as source:
            approved = load_approved_registry(source.read(131073),
                os.environ.get("PROJECT_RELEASE_CATALOG_POLICY_SHA256"),
                os.environ.get("PROJECT_RELEASE_CATALOG_AUTHORITY"))
        query = catalog_writer_port(issuer_url, request_token)
        if args.catch_up:
            from catch_up_project_releases import catch_up_project_releases
            result = catch_up_project_releases(approved, read=project_release_github_read, query=query)
        else:
            require(args.scope in approved, "project_release_catalog_scope_unapproved")
            digests = publish_attempt(approved[args.scope], args.run, args.attempt, read=project_release_github_read, query=query)
            result = {"run": args.run, "attempt": args.attempt, "descriptor_digests": digests,
                      "production_readback": True}
    except ReleaseRejected as error:
        # Keep server responses, download metadata and credentials out of Actions logs.
        category = str(error)
        if category in TRANSPORT_REJECTION_CATEGORIES:
            sys.exit(f"Protected project release publication did not confirm ({category})")
        sys.exit("Protected project release publication did not confirm")
    except OSError:
        sys.exit("Protected project release publication did not confirm")
    print(canonical(result).decode("ascii"))


if __name__ == "__main__":
    main()

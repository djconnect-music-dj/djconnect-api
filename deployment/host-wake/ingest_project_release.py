"""Publish one approved Apple signing attempt and independently read back its rows."""

import argparse
import os
from pathlib import Path
import sys

from ingest_ordinary_distributions import catalog_query_port
from project_release_catalog_canary import load_approved_policy
from project_release_catalog_writer import ingest_exact_project_release
from verified_iphone_release import ReleaseRejected, canonical, project_release_github_read, require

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
    parser.add_argument("--approved-policy", required=True, type=Path)
    parser.add_argument("--run", required=True, type=int)
    parser.add_argument("--attempt", required=True, type=int)
    args = parser.parse_args()
    try:
        # Keep the D1 write credential out of the GitHub subprocess environment.
        token = os.environ.pop("PROJECT_RELEASE_CATALOG_D1_API_TOKEN", None)
        require(os.environ.get("PROJECT_RELEASE_CATALOG_WRITE_ENABLED") == "1"
                and bool(os.environ.get("GH_TOKEN")), "project_release_catalog_write_disabled")
        with args.approved_policy.open("rb") as source:
            approved = load_approved_policy(source.read(131073),
                                            os.environ.get("PROJECT_RELEASE_CATALOG_POLICY_SHA256"))
        require(approved.authority == os.environ.get("PROJECT_RELEASE_CATALOG_AUTHORITY"),
                "project_release_catalog_authority_mismatch")
        query = catalog_query_port(os.environ.get("PROJECT_RELEASE_CATALOG_CLOUDFLARE_ACCOUNT_ID"), token)
        digests = publish_attempt(approved, args.run, args.attempt, read=project_release_github_read, query=query)
    except (ReleaseRejected, OSError):
        sys.exit("Protected project release publication did not confirm")
    print(canonical({"run": args.run, "attempt": args.attempt, "descriptor_digests": digests,
                     "production_readback": True}).decode("ascii"))


if __name__ == "__main__":
    main()

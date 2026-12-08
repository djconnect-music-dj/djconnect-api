"""Bounded protected catch-up for canonical Apple host distribution artifacts."""

import json
import os
import re
import sys
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ordinary_macos_signed_distribution import MAC_ARTIFACT, MAC_WORKFLOW_PATH, read_core_manifest, verify_macos_distribution_ingest
from ordinary_signed_distribution import ARTIFACT, TESTFLIGHT_WORKFLOW_PATH, verify_ordinary_distribution_ingest
from verified_iphone_release import (
    IPAD_WORKFLOW_PATH, REPOSITORY, REPOSITORY_ID, WORKFLOW_PATH, ReleaseRejected, canonical, decode, github_read, require,
)

DATABASE_ID = "476a564f-08b2-4966-83b0-1221e2a4d063"
WORKFLOW_PATHS = (WORKFLOW_PATH, IPAD_WORKFLOW_PATH, TESTFLIGHT_WORKFLOW_PATH)
_PAGE_SIZE, _PAGES, _MAX_UNPUBLISHED_LOOKUPS = 10, 3, 24
_FIND = "SELECT signed_receipt_sha256 FROM ordinary_host_wake_distributions WHERE run_id=? AND run_attempt=?"
_FIND_MAC = "SELECT signed_receipt_sha256 FROM ordinary_macos_alert_distributions WHERE run_id=? AND run_attempt=?"


class _DenyRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        raise ReleaseRejected("catalog_transport_redirect")


def catalog_query_port(account, token):
    """Fixed production database and exact parameterized catalog statements."""
    require(isinstance(account, str) and re.fullmatch(r"[a-f0-9]{32}", account) and
            isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_.-]{20,256}", token), "catalog_custody_unavailable")
    url = f"https://api.cloudflare.com/client/v4/accounts/{account}/d1/database/{DATABASE_ID}/query"
    opener = build_opener(_DenyRedirect())

    def query(statement, params):
        request = Request(url, method="POST", headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                          data=canonical({"sql": statement, "params": [str(value) for value in params]}))
        try:
            with opener.open(request, timeout=15) as result:
                document = decode(result.read(131_073))
        except (URLError, OSError):
            raise ReleaseRejected("catalog_provider_unavailable") from None
        result = document.get("result")
        require(document.get("success") is True and isinstance(result, list) and len(result) == 1 and
                isinstance(result[0], dict) and result[0].get("success") is True and
                isinstance(result[0].get("results"), list), "catalog_provider_rejected")
        return result[0]["results"]

    return query


def _eligible_runs(workflow, read_release):
    filename = workflow.rsplit("/", 1)[-1]
    for page in range(1, _PAGES + 1):
        path = (f"repos/{REPOSITORY}/actions/workflows/{filename}/runs?branch=main&status=success"
                f"&event=workflow_dispatch&per_page={_PAGE_SIZE}&page={page}")
        runs = decode(read_release(path)).get("workflow_runs")
        require(isinstance(runs, list) and len(runs) <= _PAGE_SIZE, "invalid_release_run_index")
        for run in runs:
            require(isinstance(run, dict) and run.get("path") == workflow and run.get("head_branch") == "main" and
                    run.get("status") == "completed" and run.get("conclusion") == "success" and
                    run.get("event") == "workflow_dispatch" and (run.get("head_repository") or {}).get("id") == REPOSITORY_ID and
                    type(run.get("id")) is int and 0 < run["id"] < 10**20 and type(run.get("run_attempt")) is int and
                    0 < run["run_attempt"] < 10**10, "untrusted_release_run_index")
            yield run["id"], run["run_attempt"]
        if len(runs) < _PAGE_SIZE:
            break


def catch_up_ordinary_distributions(read_release, query, *, include_mac=False, read_mac_manifest=read_core_manifest):
    completed, seen = {"retained": 0, "already_retained": 0, "not_published": 0, "rejected": 0}, set()
    for workflow in (*WORKFLOW_PATHS, MAC_WORKFLOW_PATH) if include_mac else WORKFLOW_PATHS:
        is_mac = workflow == MAC_WORKFLOW_PATH
        find, artifact_name, verify, digest_index = (
            (_FIND_MAC, MAC_ARTIFACT, verify_macos_distribution_ingest, 2) if is_mac else
            (_FIND, ARTIFACT, verify_ordinary_distribution_ingest, 9)
        )
        attempted = 0
        try:
            for run_id, attempt in _eligible_runs(workflow, read_release):
                coords = str(run_id), str(attempt)
                if coords in seen:
                    continue
                seen.add(coords)
                try:
                    previous = query(find, coords)
                    if previous:
                        # Includes retired rows. A replay may never restore release evidence.
                        require(len(previous) == 1 and isinstance(previous[0], dict) and
                                isinstance(previous[0].get("signed_receipt_sha256"), str) and
                                re.fullmatch(r"[a-f0-9]{64}", previous[0]["signed_receipt_sha256"]),
                                "catalog_readback_invalid")
                        completed["already_retained"] += 1
                        continue
                    if attempted >= _MAX_UNPUBLISHED_LOOKUPS:
                        break
                    attempted += 1
                    path = f"repos/{REPOSITORY}/actions/runs/{run_id}/artifacts?per_page=100"
                    data = read_release(path)
                    artifacts = decode(data).get("artifacts")
                    require(isinstance(artifacts, list) and len(artifacts) <= 100, "incomplete_release_artifact_index")
                    entries = [item for item in artifacts if isinstance(item, dict) and item.get("name") == artifact_name]
                    if not entries or (len(entries) == 1 and entries[0].get("expired") is True):
                        completed["not_published"] += 1
                        continue
                    candidate = verify(
                        run_id, lambda query_path: data if query_path == path else read_release(query_path),
                        **({"read_manifest": read_mac_manifest} if is_mac else {}),
                    )
                    require(candidate.parameters[:2] == coords, "distribution_attempt_changed")
                    rows = query(candidate.sql, candidate.parameters)
                    require(rows == [{"run_id": coords[0], "run_attempt": coords[1]}], "catalog_write_unconfirmed")
                    readback = query(find, coords)
                    require(readback == [{"signed_receipt_sha256": candidate.parameters[digest_index]}], "catalog_readback_mismatch")
                    completed["retained"] += 1
                except ReleaseRejected:
                    completed["rejected"] += 1
        except ReleaseRejected:
            completed["rejected"] += 1
    return completed


def main():
    try:
        # Do not expose the separate Cloudflare credential to the GitHub CLI.
        token = os.environ.pop("HOST_WAKE_DISTRIBUTION_D1_API_TOKEN", None)
        account = os.environ.get("HOST_WAKE_DISTRIBUTION_CLOUDFLARE_ACCOUNT_ID")
        github_token = os.environ.get("GH_TOKEN", "")
        require(bool(github_token), "release_read_custody_unavailable")
        report = catch_up_ordinary_distributions(github_read, catalog_query_port(account, token), include_mac=True)
        print(json.dumps(report, sort_keys=True))
        return 1 if report["rejected"] else 0
    except ReleaseRejected:
        print("Host Wake distribution catalog intake unavailable.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

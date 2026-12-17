"""Publish newly qualified Apple signing attempts from the protected catalog registry."""

from project_release_actions_evidence import CONTROLLER_BRANCH, CONTROLLER_PATH
from project_release_catalog_writer import _WRITE
from verified_iphone_release import REPOSITORY, REPOSITORY_ID, ReleaseRejected, canonical, decode, require

_PAGE_SIZE = 10
_MAX_PAGES = 2
# GitHub includes full repository and commit metadata in each run row.
_MAX_INDEX_BYTES = 262_144


def _recent_attempts(policies, read):
    filename = CONTROLLER_PATH.rsplit("/", 1)[-1]
    supported = {(p.controller.controller_commit, p.controller.release_policy.workflow_id) for p in policies}
    seen = set()
    for page in range(1, _MAX_PAGES + 1):
        path = (f"repos/{REPOSITORY}/actions/workflows/{filename}/runs?branch={CONTROLLER_BRANCH}"
                f"&status=success&event=workflow_dispatch&per_page={_PAGE_SIZE}&page={page}")
        rows = decode(read(path), max_bytes=_MAX_INDEX_BYTES).get("workflow_runs")
        require(isinstance(rows, list) and len(rows) <= _PAGE_SIZE, "project_release_run_index_invalid")
        for row in rows:
            require(isinstance(row, dict)
                    and row.get("path") in (CONTROLLER_PATH, f"{CONTROLLER_PATH}@{CONTROLLER_BRANCH}")
                    and row.get("head_branch") == CONTROLLER_BRANCH and row.get("status") == "completed"
                    and row.get("conclusion") == "success" and row.get("event") == "workflow_dispatch"
                    and (row.get("repository") or {}).get("id") == REPOSITORY_ID
                    and (row.get("head_repository") or {}).get("id") == REPOSITORY_ID,
                    "project_release_run_index_untrusted")
            coordinate = (row.get("id"), row.get("run_attempt"))
            require(all(type(value) is int and value > 0 for value in coordinate)
                    and coordinate not in seen, "project_release_run_index_ambiguous")
            seen.add(coordinate)
            pair = (row.get("head_sha"), row.get("workflow_id"))
            if pair in supported:
                yield coordinate, pair
        if len(rows) < _PAGE_SIZE:
            return


def catch_up_project_releases(approved, *, read, query):
    # Import the existing production entrypoint lazily so manual execution and
    # scheduled discovery share exactly the same attempt validator and readback.
    from ingest_project_release import _READBACK, publish_attempt

    policies = tuple(approved.values())
    require(bool(policies), "project_release_catalog_scope_unapproved")
    results = {"retained": 0, "already_retained": 0, "unqualified": 0}
    for (run, attempt), pair in reversed(list(_recent_attempts(policies, read))):
        for policy in policies:
            p = policy.controller
            if (p.controller_commit, p.release_policy.workflow_id) != pair:
                continue
            storage_reached = False
            already_retained = False

            def checked_query(statement, params):
                nonlocal storage_reached, already_retained
                storage_reached = True
                if statement != _WRITE:
                    return query(statement, params)
                batch = decode(b'{"rows":' + params[0].encode("ascii") + b'}')["rows"]
                expected = sorted(row["descriptor_digest"] for row in batch)
                arguments = [policy.authority, canonical(expected).decode("ascii")]
                previous = query(_READBACK, arguments)
                exact = [{"descriptor_digest": digest} for digest in expected]
                if previous == exact:
                    already_retained = True
                    return previous
                require(previous == [], "project_release_catalog_partial_readback")
                return query(statement, params)

            try:
                publish_attempt(policy, run, attempt, read=read, query=checked_query)
            except ReleaseRejected:
                # A scope mismatch can be checked against another approved
                # policy. If storage was reached, propagate any ambiguity.
                if storage_reached:
                    raise
                continue
            results["already_retained" if already_retained else "retained"] += 1
            break
        else:
            results["unqualified"] += 1
    return results

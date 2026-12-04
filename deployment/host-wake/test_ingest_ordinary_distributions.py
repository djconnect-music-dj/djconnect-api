"""Synthetic network ports with actual once-only SQLite catalog intake."""

import sqlite3
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from ingest_ordinary_distributions import catch_up_ordinary_distributions, catalog_query_port
from test_ordinary_signed_distribution import distribution_fixture
from verified_iphone_release import REPOSITORY, ReleaseRejected, canonical, decode


class CatchUpTests(unittest.TestCase):
    def test_selects_successful_protected_publication_and_skips_retained_after_artifact_loss(self):
        run, documents = distribution_fixture(testflight=True)
        root = f"repos/{REPOSITORY}"
        run_path = f"{root}/actions/runs/{run}"
        listing = decode(documents[run_path])
        reads = []

        def github(path):
            reads.append(path)
            if "/actions/workflows/" in path:
                match = urlsplit(path).path.rsplit("/", 2)[-2]
                return canonical({"workflow_runs": [listing] if match == "testflight-beta.yml" else []})
            return documents[path]

        schema = Path(__file__).resolve().parents[2] / "migrations/0026_ordinary_host_wake_distributions.sql"
        with sqlite3.connect(":memory:") as db:
            db.row_factory = sqlite3.Row
            db.executescript(schema.read_text())

            def query(sql, params):
                return [dict(row) for row in db.execute(sql, params).fetchall()]

            first = catch_up_ordinary_distributions(github, query)
            self.assertEqual(first, {"retained": 1, "already_retained": 0, "not_published": 0, "rejected": 0})
            db.execute("UPDATE ordinary_host_wake_distributions SET retired=1")
            documents.clear()
            reads.clear()
            second = catch_up_ordinary_distributions(github, query)
            self.assertEqual(second, {"retained": 0, "already_retained": 1, "not_published": 0, "rejected": 0})
            self.assertTrue(all("/actions/workflows/" in path for path in reads))
            self.assertEqual(query("SELECT apns_environment,retired FROM ordinary_host_wake_distributions", ()),
                             [{"apns_environment": "production", "retired": 1}])

    def test_wrong_build_receipt_cannot_write_after_catalog_lookup(self):
        run, documents = distribution_fixture(testflight=True, overrides={"signed_team_id": "ABCDEFGHIJ"})
        listing = decode(documents[f"repos/{REPOSITORY}/actions/runs/{run}"])
        attempted = []

        def github(path):
            if "/actions/workflows/" in path:
                match = urlsplit(path).path.rsplit("/", 2)[-2]
                return canonical({"workflow_runs": [listing] if match == "testflight-beta.yml" else []})
            return documents[path]

        def query(sql, params):
            attempted.append(sql)
            return []

        self.assertEqual(catch_up_ordinary_distributions(github, query)["rejected"], 1)
        self.assertEqual(len(attempted), 1)
        self.assertTrue(attempted[0].startswith("SELECT"))

    def test_missing_dedicated_custody_is_rejected_before_provider_contact(self):
        for account, token in (("not-an-account", "Z" * 32), ("a" * 32, None)):
            with self.subTest(account=account), self.assertRaisesRegex(ReleaseRejected, "catalog_custody_unavailable"):
                catalog_query_port(account, token)


if __name__ == "__main__":
    unittest.main()

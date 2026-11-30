import hashlib
import json
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

from scripts.check_production_d1_migrations import verify


class ProductionD1MigrationTests(unittest.TestCase):
    first = "0001_initial.sql"
    second = "0002_erasure.sql"

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        (self.directory / self.first).write_text("CREATE TABLE example (id INTEGER);")
        sql = b"DELETE FROM example;"
        (self.directory / self.second).write_bytes(sql)
        self.boundary = {
            "preflight_pending": [self.second],
            "pending_sha256": {self.second: hashlib.sha256(sql).hexdigest()},
        }

    def verify(self, *applied, boundary=None, after_apply=False):
        return verify(
            self.boundary if boundary is None else boundary,
            self.directory,
            [{"success": True, "results": [{"name": name} for name in applied]}],
            after_apply=after_apply,
        )

    def test_exact_migration_and_post_apply(self):
        self.assertEqual(self.verify(self.first), [self.second])
        self.assertEqual(self.verify(self.first, self.second, after_apply=True), [])

    def test_no_pending_with_existing_manifest(self):
        self.assertEqual(
            self.verify(self.first, self.second, boundary={"preflight_pending": []}), []
        )

    def test_unapproved_pending_migration(self):
        with self.assertRaisesRegex(ValueError, "release state"):
            self.verify(self.first, boundary={"preflight_pending": []})
        (self.directory / "0003_unreviewed.sql").touch()
        with self.assertRaisesRegex(ValueError, "release suffix"):
            self.verify(self.first)

    def test_missing_or_altered_migration_hash(self):
        with self.assertRaisesRegex(ValueError, "allowlist"):
            self.verify(self.first, boundary={"preflight_pending": [self.second]})
        (self.directory / self.second).write_bytes(b"DELETE FROM another_table;")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.verify(self.first)

    def test_partial_unexpected_or_unverified_ledger(self):
        for applied, after_apply in [
            ([], False),
            ([self.first, self.second], False),
            ([self.first, "0002_unknown.sql"], False),
            ([self.first], True),
            ([self.second, self.first], True),
        ]:
            with self.subTest(applied=applied, after_apply=after_apply):
                with self.assertRaisesRegex(ValueError, "release state"):
                    self.verify(*applied, after_apply=after_apply)
        with self.assertRaisesRegex(ValueError, "successful result"):
            verify(self.boundary, self.directory, [{"success": False}])

    def test_rejects_nested_migrations(self):
        (self.directory / "nested").mkdir()
        with self.assertRaisesRegex(ValueError, "Unexpected entry"):
            self.verify(self.first)


class HostAppWakeReceivingMigrationTests(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]
    filename = "0023_host_app_wake_receiving.sql"

    @staticmethod
    def schema(db):
        return dict(db.execute("SELECT name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))

    def test_installs_empty_exact_receiving_schema_and_preserves_existing_state(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("PRAGMA foreign_keys=ON")
        migrations = self.root / "migrations"
        for path in sorted(migrations.glob("*.sql")):
            if path.name >= self.filename:
                break
            db.executescript(path.read_text())
        db.execute(
            "INSERT INTO install_tokens (id, ha_install_id, token_hash, token_prefix) VALUES (?, ?, ?, ?)",
            ("preserved-install", "example-ha", "sample-token-hash", "example"),
        )
        before = self.schema(db)
        db.executescript((migrations / self.filename).read_text())
        after = self.schema(db)
        self.assertEqual({name: after[name] for name in before}, before)
        added = set(after) - set(before)
        self.assertTrue(added)
        self.assertTrue(all(name.startswith(("host_app_wake_", "host_wake_")) for name in added))
        self.assertEqual(db.execute("SELECT id FROM install_tokens").fetchall(), [("preserved-install",)])
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(db.execute("SELECT * FROM host_wake_current_verified_targets").fetchall(), [])
        for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
            if name in added:
                self.assertEqual(db.execute(f'SELECT count(*) FROM "{name}"').fetchone(), (0,))
        receiving_guard = self.root / "coordinator/host-app-wake-receiving/guard-schema.ts"
        expected = json.loads(re.search(r"const expected = (\{[^\n]+\}) as const", receiving_guard.read_text())[1])
        self.assertEqual(len(expected), 7)
        for name, digest in expected.items():
            with self.subTest(name=name):
                text = re.sub(r"--[^\n]*", "", after[name]).strip()
                text = re.sub(r"CREATE (VIEW|TRIGGER) IF NOT EXISTS", r"CREATE \1", text)
                text = re.sub(r"\s+", " ", text).removesuffix(";").strip()
                self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), digest)

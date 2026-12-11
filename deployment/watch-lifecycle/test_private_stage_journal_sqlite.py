"""Store-side CAS conformance with two real SQLite connections. No deployment adapter."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, closing
from dataclasses import replace
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest import TestCase

from consume_watch_machine_production import Denied
from private_stage_journal import PrivateStageJournal, PriorSpend, operation_id
from stage_watch_machine_private import Authority, EFFECT_SCOPE, Inputs, PrivateState, READ_SCOPE


class FixtureSQLite:
    """Reference transaction semantics only. Never loaded by the protected runner."""
    def __init__(self, path):
        self.path = path
        self.before_append = lambda: None
        self.after_commit = lambda: None

    @contextmanager
    def connect(self):
        # Do not silently create/reset a database on reopen.
        with closing(sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True, timeout=5,
                                     isolation_level=None)) as db:
            db.execute("PRAGMA synchronous=FULL")
            yield db

    @classmethod
    def initialize(cls, path, epoch):
        if path.exists():
            raise ValueError("fixture cannot overwrite journal")
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE live_epoch (id INTEGER PRIMARY KEY CHECK(id=1), epoch TEXT NOT NULL);
                CREATE TABLE spend (slot TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL) WITHOUT ROWID;
                CREATE TRIGGER reject_update BEFORE UPDATE ON spend BEGIN SELECT RAISE(ABORT,'immutable'); END;
                CREATE TRIGGER reject_delete BEFORE DELETE ON spend BEGIN SELECT RAISE(ABORT,'immutable'); END;
                CREATE TRIGGER reject_replace BEFORE INSERT ON spend
                  WHEN EXISTS (SELECT 1 FROM spend WHERE slot=NEW.slot)
                  BEGIN SELECT RAISE(ABORT,'immutable'); END;
                """)
            db.execute("INSERT INTO live_epoch VALUES (1,?)", (epoch,))
            db.commit()
        return cls(path)

    def epoch_is_current(self, epoch):
        with self.connect() as db:
            return db.execute("SELECT epoch FROM live_epoch WHERE id=1").fetchone() == (epoch,)

    def read(self, slot):
        with self.connect() as db:
            row = db.execute("SELECT record FROM spend WHERE slot=?", (slot,)).fetchone()
            return None if row is None else row[0]

    def append_if_current(self, *, epoch, slot, record, requires):
        self.before_append()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if (db.execute("SELECT epoch FROM live_epoch WHERE id=1").fetchone() != (epoch,)
                    or db.execute("SELECT 1 FROM spend WHERE slot=?", (slot,)).fetchone() is not None
                    or requires is not None and
                    db.execute("SELECT record FROM spend WHERE slot=?", (requires.slot,)).fetchone() != (requires.record,)):
                db.rollback()
                return False
            db.execute("INSERT INTO spend VALUES (?,?)", (slot, record))
            db.commit()
        self.after_commit()
        return True

    def change_epoch(self, epoch):
        with self.connect() as db:
            db.execute("UPDATE live_epoch SET epoch=? WHERE id=1", (epoch,))

    def phases(self):
        with self.connect() as db:
            return {row[0] for row in db.execute("SELECT json_extract(record, '$.phase') FROM spend")}


class AtomicPrivateStageJournalTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"fixture.sqlite"
        self.first, self.second = "10"*32, "11"*32
        self.store = FixtureSQLite.initialize(self.path, self.first)
        pins = Inputs("a"*40, "11"*32, "12"*32, "13"*32, "14"*32, "15"*32, 500)
        self.authority = Authority(pins, "16"*32, "17"*32, "18"*32, READ_SCOPE, EFFECT_SCOPE, 400)
        self.operation = operation_id(self.authority)
        self.state = PrivateState("16"*32, "15"*32, "19"*32, "13"*32, "20"*32, False, False, False)

    def journal(self, storage=None, epoch=None):
        return PrivateStageJournal(storage=storage or self.store, epoch=epoch or self.first,
                                   current=lambda authorized: authorized == self.authority)

    def test_epoch_rotation_between_advisory_check_and_append_cannot_burn(self):
        stale = self.journal()
        self.store.before_append = lambda: FixtureSQLite(self.path).change_epoch(self.second)
        self.assertFalse(stale.reserve_once(self.operation, self.authority))
        self.assertEqual(self.store.phases(), set())
        self.store.before_append = lambda: None
        fresh = self.journal(epoch=self.second)
        self.assertTrue(fresh.reserve_once(self.operation, self.authority))
        self.assertEqual(self.store.phases(), {"reservation"})

    def test_concurrent_distinct_connections_and_reopen_can_neither_duplicate_nor_release(self):
        two = FixtureSQLite(self.path)
        start = Barrier(2)
        self.store.before_append = two.before_append = lambda: start.wait(timeout=5)
        a, b = self.journal(), self.journal(two)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda j:j.reserve_once(self.operation, self.authority), (a,b)))
        self.assertEqual(sorted(outcomes), [False, True])
        self.store.before_append = two.before_append = lambda: None
        winner = a if outcomes[0] else b
        self.assertTrue(winner.begin_effect_once(self.operation, self.authority))
        self.assertFalse(winner.begin_effect_once(self.operation, self.authority))
        winner.confirm_once(self.operation, self.state, self.authority)
        two.change_epoch(self.second)
        reopened = FixtureSQLite(self.path)
        self.assertEqual(reopened.phases(), {"reservation", "effect", "confirmation"})
        self.assertFalse(self.journal(reopened, self.second).reserve_once(self.operation, self.authority))
        with reopened.connect() as db:
            for query in ("UPDATE spend SET record=x'00'", "DELETE FROM spend",
                          "INSERT OR REPLACE INTO spend SELECT slot, x'00' FROM spend"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                    db.execute(query)
        self.assertEqual(reopened.phases(), {"reservation", "effect", "confirmation"})

    def test_exact_predecessor_bytes_required_inside_atomic_append(self):
        j = self.journal()
        self.assertTrue(j.reserve_once(self.operation, self.authority))
        prior = j._prior(self.operation, self.authority, "reservation")
        self.assertIsInstance(prior, PriorSpend)
        self.assertFalse(self.store.append_if_current(epoch=self.first, slot="1"*64, record=b"test",
                          requires=replace(prior, record=prior.record+b" ")))
        self.assertFalse(self.store.append_if_current(epoch=self.first, slot="1"*64, record=b"test",
                          requires=replace(prior, slot="2"*64)))
        with self.assertRaises(Denied):
            j.confirm_once(self.operation, self.state, self.authority)
        self.assertEqual(self.store.phases(), {"reservation"})

    def test_commit_unknown_then_reopen_is_not_a_retry_even_after_epoch_rotation(self):
        j = self.journal()
        self.assertTrue(j.reserve_once(self.operation, self.authority))
        def lost_reply():
            raise TimeoutError("fixture lost post-commit response")
        self.store.after_commit = lost_reply
        with self.assertRaises(TimeoutError):
            j.begin_effect_once(self.operation, self.authority)
        restarted = FixtureSQLite(self.path)
        restarted.change_epoch(self.second)
        self.assertFalse(self.journal(restarted, self.second).reserve_once(self.operation, self.authority))
        self.assertEqual(restarted.phases(), {"reservation", "effect"})

    def test_stage_coordinator_uses_actual_sqlite_journal_before_effect_port(self):
        import test_stage_watch_machine_private as stage_fixtures
        from stage_watch_machine_private import stage_private

        f = stage_fixtures.StageFixture()
        f.setUp()
        self.authority = f.authority
        journal = self.journal()
        store = self.store

        class Ports:
            verify_current = f.verify_current
            read_private = f.read_private
            reserve_once = journal.reserve_once
            begin_effect_once = journal.begin_effect_once
            confirm_once = journal.confirm_once

            def publish_private_versions(self, *, operation_id, authority, expected, package, verify_current):
                # No network and no provider adapter: assert ordering at the
                # only abstract effect point using independently opened SQLite.
                verify_current()
                if FixtureSQLite(store.path).phases() != {"reservation", "effect"}:
                    raise RuntimeError("coordinator called effect port before durable spend")
                if f.state != expected or package != f.request.package:
                    raise RuntimeError("unexpected source-only fixture")
                f.state = replace(f.state, version_pointer_sha256="ef"*32,
                                  candidate_sha256=authority.inputs.artifact_sha256,
                                  private_version_set_sha256="12"*32)

        receipt = stage_private(f.request, ports=Ports(), now_ms=lambda:f.now)
        self.assertEqual(receipt.state, "staged_private")
        self.assertFalse(receipt.activation_allowed)
        self.assertEqual(f.state.active_pointer_sha256, f.old.active_pointer_sha256)
        self.assertEqual(store.phases(), {"reservation", "effect", "confirmation"})
        self.assertEqual(stage_private(f.request, ports=Ports(), now_ms=lambda:f.now).state, "already_private")

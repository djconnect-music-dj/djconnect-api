from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Lock
from unittest import TestCase

from consume_watch_machine_production import Denied
from private_stage_journal import PrivateStageJournal, operation_id
from stage_watch_machine_private import Authority, EFFECT_SCOPE, Inputs, PrivateState, READ_SCOPE


class FixtureStorage:
    def __init__(self):
        self.epoch = "10"*32
        self.records = {}
        self.lock = Lock()
        self.lose_reply = False

    def epoch_is_current(self, epoch):
        return epoch == self.epoch

    def read(self, slot):
        return self.records.get(slot)

    def append_if_current(self, *, epoch, slot, record, requires):
        with self.lock:
            if epoch != self.epoch or slot in self.records or (requires is not None and
                    self.records.get(requires.slot) != requires.record):
                return False
            self.records[slot] = record
            if self.lose_reply:
                raise TimeoutError
            return True


class PrivateJournalTests(TestCase):
    def setUp(self):
        self.store = FixtureStorage()
        self.attested = True
        pins = Inputs("a"*40, "11"*32, "12"*32, "13"*32, "14"*32, "15"*32, 500)
        self.authority = Authority(pins, "16"*32, "17"*32, "18"*32, READ_SCOPE, EFFECT_SCOPE, 400)
        self.operation = operation_id(self.authority)
        self.state = PrivateState("16"*32, "15"*32, "19"*32, "13"*32, "20"*32, False, False, False)

    def journal(self):
        return PrivateStageJournal(storage=self.store, epoch=self.store.epoch,
                                   current=lambda authorized: self.attested and authorized == self.authority)

    def test_exactly_one_runner_can_reserve_and_exactly_one_effect_can_begin(self):
        a,b = self.journal(),self.journal()
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda j:j.reserve_once(self.operation,self.authority),(a,b)))
        self.assertEqual(sorted(outcomes),[False,True])
        winner, loser = (a,b) if outcomes[0] else (b,a)
        with self.assertRaisesRegex(Denied,"NOT_THIS_ATTEMPT"):
            loser.begin_effect_once(self.operation,self.authority)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _:winner.begin_effect_once(self.operation,self.authority),(0,1)))
        self.assertEqual(sorted(outcomes),[False,True])
        winner.confirm_once(self.operation,self.state,self.authority)
        with self.assertRaisesRegex(Denied,"ALREADY_CONFIRMED"):
            winner.confirm_once(self.operation,self.state,self.authority)
        self.assertEqual(len(self.store.records),3)

    def test_uncertain_reservation_and_epoch_rotation_cannot_enable_retry(self):
        self.store.lose_reply = True
        with self.assertRaises(TimeoutError):
            self.journal().reserve_once(self.operation,self.authority)
        self.store.lose_reply = False
        self.assertFalse(self.journal().reserve_once(self.operation,self.authority))
        self.store.epoch = "21"*32
        self.assertFalse(self.journal().reserve_once(self.operation,self.authority))
        self.assertEqual(len(self.store.records),1)

    def test_uncertain_effect_can_never_start_over(self):
        j = self.journal()
        self.assertTrue(j.reserve_once(self.operation,self.authority))
        self.store.lose_reply = True
        with self.assertRaises(TimeoutError):
            j.begin_effect_once(self.operation,self.authority)
        self.store.lose_reply = False
        self.assertFalse(j.begin_effect_once(self.operation,self.authority))
        self.assertFalse(self.journal().reserve_once(self.operation,self.authority))
        self.assertEqual(len(self.store.records),2)

    def test_lost_authority_or_route_drift_cannot_confirm(self):
        j = self.journal()
        self.assertTrue(j.reserve_once(self.operation,self.authority))
        self.attested = False
        with self.assertRaisesRegex(Denied,"CUSTODY_STALE"):
            j.begin_effect_once(self.operation,self.authority)
        self.attested = True
        self.assertTrue(j.begin_effect_once(self.operation,self.authority))
        with self.assertRaisesRegex(Denied,"SCOPE_UNAVAILABLE"):
            j.confirm_once(self.operation,replace(self.state,public_route_present=True),self.authority)
        self.assertEqual(len(self.store.records),2)

    def test_wrong_operation_never_creates_a_record(self):
        with self.assertRaisesRegex(Denied,"SCOPE_MISMATCH"):
            self.journal().reserve_once("22"*32,self.authority)
        self.assertEqual(self.store.records,{})

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from protected_reservation_custody import (
    Approval, ENVIRONMENT, Journal, Pins, REPOSITORY_ID, RouteProof, WORKFLOW, approval_digest,
)
from reserve_private_worker_names import (
    Custodian, EFFECT_SCOPE, NAMES, PROVIDER_WRITE, READ, Refused, digest, plan_digest,
)


class ExternalFixture:
    """Only a simulation of independent append-only authority; not provisionable."""
    def __init__(self):
        self.epoch = "6" * 64
        self.records = {}
        self.timeout_after_commit = False

    def is_epoch_current(self, value):
        return value == self.epoch

    def read(self, slot):
        return self.records.get(slot)

    def create_once(self, record):
        if record.slot in self.records:
            return False
        self.records[record.slot] = record
        if self.timeout_after_commit:
            raise TimeoutError
        return True


class CustodyTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.root.chmod(0o700)
        self.external = ExternalFixture()
        self.pins = Pins("a"*40,"b"*40,"c"*40,"1"*64,"2"*64,"3"*64,
                         "4"*64,self.external.epoch,"7"*64)
        self.now = 1_000_000
        self.approval = Approval(self.pins,REPOSITORY_ID,WORKFLOW,ENVIRONMENT,True,True,
                                 31,1,self.now-100,self.now+5_000,plan_digest())
        self.route = RouteProof(self.pins.account_sha256,"7"*64,NAMES,True,True,
                                self.now-100,self.now+4_000)
        epoch = self.root/"epoch"
        epoch.write_bytes(self.external.epoch.encode())
        epoch.chmod(0o600)
        self.operation = digest(["DJC-WATCH-EMPTY-WORKERS-RESERVATION-V1",
                                 self.pins.account_sha256,plan_digest()])

    def journal(self):
        p = Journal(self.root,pins=self.pins,authority=lambda:self.approval,
                    route_read=lambda:self.route,external=self.external,now_ms=lambda:self.now)
        self.addCleanup(p.close)
        return p

    def test_exact_stable_spend_once_duplicate_process_rejected(self):
        first=self.journal()
        self.assertTrue(first.mark_attempt_once(self.operation,NAMES[0]))
        self.assertTrue(first.authorize_one_send(self.operation,NAMES[0]))
        with self.assertRaises(Refused):
            first.authorize_one_send(self.operation,NAMES[0])
        with self.assertRaises(Refused):
            self.journal().mark_attempt_once(self.operation,NAMES[0])
        self.assertEqual(len(self.external.records),1)

    def test_writer_signature_claim_exact_approval_and_single_parallel_sender(self):
        positive=self.journal()
        positive.mark_attempt_once(self.operation,NAMES[0])
        witness=Custodian(self.pins.account_sha256,plan_digest(),approval_digest(self.approval),
                          "a"*64,"b"*64,READ,PROVIDER_WRITE,EFFECT_SCOPE,True,self.approval.expires_at_ms)
        with self.assertRaises(Refused):
            positive.authorize_writer_claim(operation_id=self.operation,worker_name=NAMES[0],
                                            custodian=replace(witness,approval_sha256="9"*64))
        def send(_):
            try:
                return positive.authorize_writer_claim(operation_id=self.operation,worker_name=NAMES[0],
                                                       custodian=witness)
            except Refused:
                return False
        with ThreadPoolExecutor(4) as threads:
            self.assertEqual(list(threads.map(send,range(8))).count(True),1)

    def test_same_epoch_snapshot_rollback_external_still_remembers(self):
        self.journal().mark_attempt_once(self.operation,NAMES[0])
        slot, = self.external.records
        (self.root/slot).unlink()  # simulate restored filesystem only in temp
        with self.assertRaises(Refused):
            self.journal().mark_attempt_once(self.operation,NAMES[0])

    def test_restored_or_unrecognized_epoch_and_clock_rollback(self):
        original=self.journal()
        self.external.epoch="9"*64
        with self.assertRaises(Refused):
            self.journal()
        self.external.epoch=self.pins.storage_epoch_sha256
        self.now-=1
        with self.assertRaises(Refused):
            original.mark_attempt_once(self.operation,NAMES[0])

    def test_network_ambiguous_spend_burns_both_local_and_external(self):
        self.external.timeout_after_commit=True
        first=self.journal()
        with self.assertRaises(TimeoutError):
            first.mark_attempt_once(self.operation,NAMES[0])
        with self.assertRaises(Refused):
            first.authorize_one_send(self.operation,NAMES[0])
        with self.assertRaises(Refused):
            self.journal().mark_attempt_once(self.operation,NAMES[0])
        self.assertEqual(len(self.external.records),1)

    def test_expiry_withdrawal_or_wrong_hosted_claim_before_send(self):
        for changed in ({"environment":"production"},{"protected_main":False},
                        {"repository_id":1},{"approval_verified":False},
                        {"expires_at_ms":self.now}):
            saved=self.approval
            self.approval=replace(saved,**changed)
            with self.subTest(changed=changed), self.assertRaises(Refused):
                self.journal()
            self.approval=saved
        positive=self.journal()
        self.assertTrue(positive.mark_attempt_once(self.operation,NAMES[0]))
        self.now=self.approval.expires_at_ms
        with self.assertRaises(Refused):
            positive.authorize_one_send(self.operation,NAMES[0])

    def test_freshness_or_exclusive_custody_withdrawal_after_burn(self):
        positive=self.journal()
        positive.mark_attempt_once(self.operation,NAMES[0])
        saved=self.route
        for changes in ({"exclusive_route_owner_current":False},
                        {"all_zones_domains_dns_access_and_subdomains_verified_closed":False},
                        {"expires_at_ms":self.now}, {"names":NAMES[:2]}):
            self.route=replace(saved,**changes)
            with self.subTest(changes=changes), self.assertRaises(Refused):
                positive.authorize_one_send(self.operation,NAMES[0])
        self.route=saved
        self.assertTrue(positive.authorize_one_send(self.operation,NAMES[0]))

    def test_ambiguous_provider_request_no_send_or_adoption_on_restart(self):
        positive=self.journal()
        positive.mark_attempt_once(self.operation,NAMES[0])
        positive.authorize_one_send(self.operation,NAMES[0])  # provider response lost
        restart=self.journal()
        with self.assertRaises(Refused):
            restart.authorize_one_send(self.operation,NAMES[0])
        with self.assertRaises(Refused):
            restart.mark_attempt_once(self.operation,NAMES[0])

if __name__ == "__main__":
    unittest.main()

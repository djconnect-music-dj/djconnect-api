"""Private callable; the hosted CLI has no protected effects dependencies."""
from __future__ import annotations

from dataclasses import dataclass
import http.client
from cloudflare_empty_worker_writer import Claim, CloudflareEmptyWorkerWriter
from protected_reservation_custody import Journal as RunnerJournal, approval_digest
from reserve_private_worker_names import Custodian, Journal, need, reserve_exact_three
from verify_empty_worker_reservation import read_verified_create_review, WORKFLOW, RELAY, COMMIT
from consume_watch_machine_production import Denied, exact_locator, parsed


@dataclass(frozen=True)
class ProtectedEffects:
    runner: RunnerJournal
    receipts: object  # authenticated reader/confirmation ports, distinct from writer
    claim_broker: Claim


class _JoinedPorts:
    def __init__(self, *, effects, now_ms, connect, review_expiry):
        self.runner, self.receipts = effects.runner, effects.receipts
        self.writer = CloudflareEmptyWorkerWriter(claim=self._claim, now_ms=now_ms, connect=connect)
        self.broker = effects.claim_broker
        self.review_expiry = review_expiry

    def authorize(self, selected):
        a = self.runner.verify_live_custody()
        witness = self.receipts.authorize(selected)
        need(type(witness) is Custodian and witness.account_sha256 == a.pins.account_sha256
             and witness.approval_sha256 == approval_digest(a)
             and witness.plan_sha256 == a.plan_sha256
             and type(witness.expires_at_ms) is int
             and witness.expires_at_ms <= a.expires_at_ms <= self.review_expiry
             and self.runner.verify_live_custody() == a, "RESERVATION_JOINED_CUSTODY_UNBOUND")
        return witness

    def inspect_name(self, custodian, name):
        return self.receipts.inspect_name(custodian,name)

    def inspect_id(self, custodian, worker_id):
        return self.receipts.inspect_id(custodian,worker_id)

    def journal_read(self, operation_id, name):
        state = self.receipts.journal_read(operation_id,name)
        spent = self.runner.spend_status(operation_id,name)
        need(type(state) is Journal, "RESERVATION_JOINED_RECEIPT_UNAVAILABLE")
        if state.state == "confirmed":
            need(spent == "witnessed", "RESERVATION_JOINED_PRIOR_SPEND_UNAVAILABLE")
        elif spent != "unseen":
            return Journal("attempted_unknown")
        return state

    def mark_attempt_once(self, operation_id, name, custodian):
        need(self.authorize(custodian.plan_sha256) == custodian, "RESERVATION_JOINED_CUSTODY_CHANGED")
        return self.runner.mark_attempt_once(operation_id,name)

    def _claim(self, *, operation_id, custodian, worker_name):
        need(self.runner.authorize_writer_claim(operation_id=operation_id,custodian=custodian,
                                                worker_name=worker_name) is True,
             "RESERVATION_JOINED_SEND_UNAVAILABLE")
        return self.broker(operation_id=operation_id,custodian=custodian,worker_name=worker_name)

    def create_metadata_once(self, **kwargs):
        return self.writer.create_metadata_once(**kwargs)

    def confirm_once(self, permanent_receipt, custodian):
        need(self.authorize(custodian.plan_sha256) == custodian, "RESERVATION_JOINED_CUSTODY_CHANGED")
        return self.receipts.confirm_once(permanent_receipt,custodian)


def execute_protected_create(gh, *, effects=None, now_ms, connect=http.client.HTTPSConnection, **coordinates):
    """Exact immutable readback followed by the actual guarded transaction."""
    intent, review = read_verified_create_review(gh, now=now_ms(), **coordinates)
    if type(effects) is not ProtectedEffects or type(effects.runner) is not RunnerJournal:
        raise Denied("RESERVATION_PROTECTED_WRITE_ADAPTER_UNAVAILABLE")
    blob = parsed(gh,f"/repos/{RELAY}/contents/{WORKFLOW}?ref={review['workflow_sha']}").get("sha")
    exact_locator(blob,COMMIT,"RESERVATION_JOINED_WORKFLOW_BLOB_UNAVAILABLE")
    approval = effects.runner.verify_live_custody()
    need(str(approval.run_id) != review["run_id"], "RESERVATION_JOINED_DISTINCT_CREATE_RUN_REQUIRED")
    p = effects.runner.pins
    need(p.source_sha == review["workflow_sha"] and p.workflow_blob == blob
         and p.core_manifest_sha == review["core_manifest_sha"]
         and p.intent_sha256 == review["core_intent_sha256"]
         and p.prior_inventory_sha256 == coordinates["receipt_digest"]
         and p.account_sha256 == review["account_scope_sha256"] == intent["account_sha256"],
         "RESERVATION_JOINED_REVIEW_UNBOUND")
    need(all(row["state"] != "existing_not_verified_empty" for row in review["metadata_observations"]),
         "RESERVATION_JOINED_REVIEW_NOT_EMPTY")
    return reserve_exact_three(ports=_JoinedPorts(effects=effects,now_ms=now_ms,connect=connect,
                            review_expiry=review["expires_at_ms"]),now_ms=now_ms)

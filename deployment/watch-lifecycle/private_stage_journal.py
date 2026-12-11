"""One-use private Watch staging journal; never creates Cloudflare versions.

The protected runner must supply independent, durable, immutable storage.
No local disk, process-only, or automatically recreated storage is a fallback.
"""
from dataclasses import dataclass
from secrets import token_hex
from threading import Lock
from typing import Protocol

from consume_watch_machine_production import DIGEST, canonical, digest, is_match, need
from stage_watch_machine_private import Authority, PrivateState, exact_state


@dataclass(frozen=True)
class PriorSpend:
    slot: str
    record: bytes


class DurableSpendStorage(Protocol):
    def epoch_is_current(self, epoch: str) -> bool: ...
    def read(self, slot: str) -> bytes | None: ...
    def append_if_current(self, *, epoch: str, slot: str, record: bytes,
                          requires: PriorSpend | None) -> bool:
        """One linearizable transaction in the independently authenticated store.

        Require the externally current epoch, the exact immutable predecessor
        bytes when supplied, and an unoccupied slot before a durable commit.
        Return True only for this commit. No overwrite, rollback, restore to a
        shorter history, client-side emulation or retry after uncertainty.
        """
        ...


def operation_id(authority: Authority) -> str:
    inputs = authority.inputs
    return digest(canonical(["DJC-WATCH-PRIVATE-STAGE-V1", inputs.source, inputs.manifest_sha256,
        inputs.artifact_sha256, authority.resource_scope_sha256, inputs.rollback_digest]))


class PrivateStageJournal:
    def __init__(self, *, storage: DurableSpendStorage, epoch: str, current):
        need(is_match(DIGEST, epoch) and epoch != "0"*64, "PRIVATE_STAGE_JOURNAL_EPOCH_INVALID")
        self.storage, self.epoch, self.current = storage, epoch, current
        self._attempt = token_hex(32)
        self._won = set()
        self._lock = Lock()

    def _checked(self, operation, authority):
        need(type(authority) is Authority and operation == operation_id(authority), "PRIVATE_STAGE_JOURNAL_SCOPE_MISMATCH")
        need(self.storage.epoch_is_current(self.epoch) is True and self.current(authority) is True,
             "PRIVATE_STAGE_JOURNAL_CUSTODY_STALE")

    @staticmethod
    def _slot(operation, phase):
        # Excluding the storage epoch from the key prevents epoch rotation from
        # converting an existing immutable operation into a fresh slot.
        return digest(canonical(["DJC-WATCH-PRIVATE-STAGE-SPEND-V1", operation, phase]))

    def _record(self, operation, authority, phase, version_set=None):
        return canonical({"operation": operation, "phase": phase, "epoch": self.epoch,
            "attempt": self._attempt, "resource_scope": authority.resource_scope_sha256,
            "artifact_sha256": authority.inputs.artifact_sha256, "private_version_set_sha256": version_set})

    def _prior(self, operation, authority, phase):
        return PriorSpend(self._slot(operation, phase), self._record(operation, authority, phase))

    def _burn(self, operation, authority, phase, version_set=None, *, requires=None):
        self._checked(operation, authority)
        slot = self._slot(operation, phase)
        expected = self._record(operation, authority, phase, version_set)
        if self.storage.append_if_current(epoch=self.epoch, slot=slot, record=expected, requires=requires) is not True:
            return False
        self._checked(operation, authority)
        need(self.storage.read(slot) == expected, "PRIVATE_STAGE_JOURNAL_SPEND_UNCERTAIN")
        return True

    def reserve_once(self, operation, authority):
        with self._lock:
            if not self._burn(operation, authority, "reservation"):
                return False
            self._won.add(operation)
            return True

    def begin_effect_once(self, operation, authority):
        """Call before the first provider effect, never as a recovery path."""
        with self._lock:
            self._checked(operation, authority)
            need(operation in self._won, "PRIVATE_STAGE_JOURNAL_NOT_THIS_ATTEMPT")
            return self._burn(operation, authority, "effect",
                              requires=self._prior(operation, authority, "reservation"))

    def confirm_once(self, operation, state: PrivateState, authority):
        """Record independent readback; does not release or permit activation."""
        with self._lock:
            self._checked(operation, authority)
            state = exact_state(state, authority)
            need(operation in self._won and state.candidate_sha256 == authority.inputs.artifact_sha256,
                 "PRIVATE_STAGE_JOURNAL_CONFIRM_UNBOUND")
            need(self._burn(operation, authority, "confirmation", state.private_version_set_sha256,
                            requires=self._prior(operation, authority, "effect")),
                 "PRIVATE_STAGE_JOURNAL_ALREADY_CONFIRMED")

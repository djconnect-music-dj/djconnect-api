"""Review-only single-host reservation journal; no GitHub or Cloudflare connector.

This code cannot be activated with config or a local directory alone. Its ports
must authenticate the exact protected run/environment and an independent durable
create-once witness. They must not be backed by the same restore domain.
"""
from dataclasses import dataclass
import os
import re
import stat
from threading import Lock

from reserve_private_worker_names import (
    Custodian, HEX, MAX_LEASE_MS, NAMES, canonical, digest, match, need, plan_digest,
)

REPOSITORY_ID = 1275206655
WORKFLOW = ".github/workflows/watch-machine-empty-worker-reservation.yml"
ENVIRONMENT = "watch-machine-production"
SHA = re.compile(r"[0-9a-f]{40}")
MAX_CLOSURE_MS = 5_000


@dataclass(frozen=True)
class Pins:
    source_sha: str
    workflow_blob: str
    core_manifest_sha: str
    intent_sha256: str
    prior_inventory_sha256: str
    account_sha256: str
    host_principal_sha256: str
    storage_epoch_sha256: str
    route_policy_sha256: str


@dataclass(frozen=True)
class Approval:
    pins: Pins
    repository_id: int
    workflow_path: str
    environment: str
    protected_main: bool
    approval_verified: bool
    run_id: int
    attempt: int
    approved_at_ms: int
    expires_at_ms: int
    plan_sha256: str


@dataclass(frozen=True)
class RouteProof:
    account_sha256: str
    route_policy_sha256: str
    names: tuple[str, ...]
    all_zones_domains_dns_access_and_subdomains_verified_closed: bool
    exclusive_route_owner_current: bool
    observed_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True)
class Spend:
    slot: str
    epoch: str
    approval_sha256: str


def approval_digest(a):
    p = a.pins
    return digest(["DJC-WATCH-RESERVATION-RUN-APPROVAL-V1",a.repository_id,a.workflow_path,a.environment,
        p.source_sha,p.workflow_blob,p.core_manifest_sha,p.intent_sha256,p.prior_inventory_sha256,
        p.account_sha256,p.host_principal_sha256,p.storage_epoch_sha256,p.route_policy_sha256,
        a.run_id,a.attempt,a.approved_at_ms,a.expires_at_ms,a.plan_sha256])


class Journal:
    """Pre-effect burn. Confirmation is separately reconciled with provider reads.

    `authority` obtains independently authenticated live approval; `route_read`
    supplies current read-only closure and exclusive authority. External must
    provide `is_epoch_current(epoch)`, `read(slot)`, and atomic durable
    `create_once(Spend)` whose response true means a new committed entry. It
    cannot be this RAM/process/disk; an expired artifact is not a spent record.
    No port/fallback is supplied by the repo today.
    """

    def __init__(self, path, *, pins, authority, route_read, external, now_ms):
        self.pins, self.authority, self.route_read = pins,authority,route_read
        self.external, self.now_ms = external,now_ms
        self.fd = None
        self.prev_ms = 0
        self.own = {}
        self.sent = set()
        self._send_lock = Lock()
        self.approval = None
        need(type(pins) is Pins and all(match(SHA,x) for x in
             (pins.source_sha,pins.workflow_blob,pins.core_manifest_sha)) and
             all(match(HEX,x) for x in (pins.intent_sha256,pins.prior_inventory_sha256,pins.account_sha256,
              pins.host_principal_sha256,pins.storage_epoch_sha256,pins.route_policy_sha256)),"RUNNER_PINS_INVALID")
        self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st = os.fstat(self.fd)
            need(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,"RUNNER_JOURNAL_NOT_PRIVATE")
            need(self._read("epoch") == self.pins.storage_epoch_sha256.encode("ascii"),"RUNNER_EPOCH_UNBOUND")
            self._current()
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def _read(self, entry):
        try:
            fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        except FileNotFoundError:
            return None
        try:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
                 and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= 4096,"RUNNER_JOURNAL_RECORD_UNSAFE")
            payload = os.read(fd,4097)
            need(len(payload) == st.st_size,"RUNNER_JOURNAL_INCOMPLETE")
            return payload
        finally:
            os.close(fd)

    def _clock(self):
        now = self.now_ms()
        need(type(now) is int and now >= self.prev_ms,"RUNNER_TIME_ROLLBACK")
        self.prev_ms = now
        return now

    def _current(self):
        before = self._clock()
        a = self.authority()
        route = self.route_read()
        epoch_current = self.external.is_epoch_current(self.pins.storage_epoch_sha256)
        now = self._clock()
        need(type(a) is Approval and a.pins == self.pins and a.repository_id == REPOSITORY_ID and
             a.workflow_path == WORKFLOW and a.environment == ENVIRONMENT and a.protected_main is True and
             a.approval_verified is True and type(a.run_id) is int and a.run_id > 0 and
             type(a.attempt) is int and a.attempt > 0 and all(type(t) is int for t in (a.approved_at_ms,a.expires_at_ms))
             and a.approved_at_ms <= before <= now < a.expires_at_ms <= a.approved_at_ms+MAX_LEASE_MS and
             a.plan_sha256 == plan_digest() and epoch_current is True and
             (self.approval is None or self.approval == a), "RUNNER_APPROVAL_OR_EPOCH_UNAVAILABLE")
        need(type(route) is RouteProof and route.account_sha256 == self.pins.account_sha256 and
             route.route_policy_sha256 == self.pins.route_policy_sha256 and route.names == NAMES and
             route.all_zones_domains_dns_access_and_subdomains_verified_closed is True and
             route.exclusive_route_owner_current is True and
             all(type(t) is int for t in (route.observed_at_ms,route.expires_at_ms)) and
             route.observed_at_ms <= now < route.expires_at_ms <= route.observed_at_ms+MAX_CLOSURE_MS,
             "RUNNER_ROUTE_CUSTODY_UNAVAILABLE")
        self.approval = a
        return a

    def _slot(self, operation,name):
        need(name in NAMES and operation == digest(["DJC-WATCH-EMPTY-WORKERS-RESERVATION-V1",
              self.pins.account_sha256,plan_digest()]), "RUNNER_OPERATION_MISMATCH")
        return digest(["DJC-WATCH-ONE-USE-SLOT-V1",operation,name])

    def mark_attempt_once(self, operation, name):
        a = self._current()
        slot = self._slot(operation,name)
        need(self.external.read(slot) is None and self._read(slot) is None, "RUNNER_ALREADY_SPENT_OR_UNCERTAIN")
        claim = Spend(slot,self.pins.storage_epoch_sha256,approval_digest(a))
        data = canonical(claim.__dict__)
        fd = os.open(slot,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.fd)
        try:
            need(os.write(fd,data) == len(data), "RUNNER_JOURNAL_INCOMPLETE")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self.fd)
        self._current()
        need(self.external.create_once(claim) is True,"RUNNER_SPEND_UNCERTAIN_NO_RETRY")
        self._current()
        need(self.external.read(slot) == claim and self._read(slot) == data,
             "RUNNER_SPEND_READBACK_MISMATCH")
        self.own[slot] = claim
        return True

    def spend_status(self, operation, name):
        self._current()
        slot = self._slot(operation,name)
        remote = self.external.read(slot)
        local = self._read(slot)
        self._current()
        if remote is None and local is None:
            return "unseen"
        if (type(remote) is Spend and remote.slot == slot and remote.epoch == self.pins.storage_epoch_sha256
                and match(HEX, remote.approval_sha256)
                and (local is None or local == canonical(remote.__dict__))):
            return "witnessed"
        return "uncertain"

    def verify_live_custody(self):
        """Read-only fence, including after TLS handshake; never grants a send."""
        return self._current()

    def authorize_writer_claim(self, *, operation_id, custodian, worker_name):
        """Writer's one-use Claim gate before separately borrowing a scoped token."""
        a = self._current()
        need(type(custodian) is Custodian and custodian.plan_sha256 == a.plan_sha256
             and custodian.account_sha256 == self.pins.account_sha256
             and custodian.approval_sha256 == approval_digest(a)
             and custodian.expires_at_ms <= a.expires_at_ms, "RUNNER_WRITER_CLAIM_UNBOUND")
        return self.authorize_one_send(operation_id,worker_name)

    def authorize_one_send(self, operation, name):
        with self._send_lock:
            a = self._current()
            slot = self._slot(operation,name)
            claim = self.own.get(slot)
            need(slot not in self.sent and claim is not None and
                 claim == Spend(slot,self.pins.storage_epoch_sha256,approval_digest(a)) and
                 self.external.read(slot) == claim and self._read(slot) == canonical(claim.__dict__),
                 "RUNNER_SPEND_MISMATCH_OR_REPEAT")
            # Recheck independently after potentially slow witness IO; preserves the
            # exact approval/epoch and fresh exclusive route-custody predicate.
            self._current()
            self.sent.add(slot)
            return True

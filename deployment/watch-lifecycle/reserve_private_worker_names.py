"""Static plan and protected reservation protocol; no Cloudflare transport or live CLI."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import argparse
import json
import re
from typing import Protocol

NAMES = ("djc-watch-machine-authority", "djc-watch-machine-broker", "djc-watch-machine-edge")
ACCOUNT_PATH = "/client/v4/accounts/{approved_account_id}/workers/workers"
REF_FIELDS = ("dispatch_namespace_outbounds", "domains", "durable_objects", "queues", "workers")
MAX_LEASE_MS = 60_000
READ = ("Workers Metadata Read-Only",)
PROVIDER_WRITE = ("Workers Scripts Write",)
EFFECT_SCOPE = ("empty_worker_metadata_create_exact_three_names",)
HEX = re.compile(r"[0-9a-f]{64}")
WORKER_ID = re.compile(r"[0-9a-f]{32}")


class Refused(ValueError):
    """Fixed redacted reason, no provider error/detail."""


def need(allowed, reason):
    if not allowed:
        raise Refused(reason)


def match(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None and set(value) != {"0"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(value):
    return sha256(canonical(value)).hexdigest()


def body(name):
    need(name in NAMES, "RESERVATION_NAME_OUTSIDE_PLAN")
    return {"name":name,"logpush":False,"observability":{"enabled":False},
            "subdomain":{"enabled":False,"previews_enabled":False},"tags":[],"tail_consumers":[]}


def dry_plan():
    return {"schema_version":1,"kind":"watch_empty_worker_metadata_reservation_v1","endpoint":ACCOUNT_PATH,
            "requests":[body(name) for name in NAMES],"preserved":["serving_routes","existing_workers","D1","DO",
                "Access","secrets","versions","schedules","provider_egress"],"execution_authorized":False}


def plan_digest():
    return digest(dry_plan())


@dataclass(frozen=True)
class Custodian:
    """Authenticated standing account/operation policy; never raw request data."""
    account_sha256: str
    plan_sha256: str
    approval_sha256: str
    reader_principal_sha256: str
    writer_principal_sha256: str
    reader_permissions: tuple
    writer_provider_permissions: tuple
    writer_allowed_scope: tuple
    because_exact_account_current: bool
    expires_at_ms: int


@dataclass(frozen=True)
class Observation:
    """Authoritative protected reader projection; missing is confirmed, not 403 or unknown."""
    account_sha256: str
    name: str
    state: str
    worker_id: str | None = None
    deployed_on: str | None = None
    subdomain_enabled: bool | None = None
    previews_enabled: bool | None = None
    references_empty: bool | None = None
    no_routes_independently_verified: bool | None = None


@dataclass(frozen=True)
class Prior:
    """Authentic durable receipt from an exact earlier independently verified reservation."""
    operation_id: str
    account_sha256: str
    name: str
    worker_id: str


@dataclass(frozen=True)
class Journal:
    # independent protected journal, not operator-supplied status
    state: str                  # unseen, attempted_unknown, confirmed
    prior: Prior | None = None


class ProtectedPorts(Protocol):
    def authorize(self, plan_sha256: str) -> Custodian | None:
        """Independently verify exact owner approval, selected account, provider
        capability and guarded workflow restriction. Missing authentication denies."""

    def inspect_name(self, custodian: Custodian, name: str) -> Observation:
        """Produce exact provider result, with independent route-absence proof.
        Only 404 known not-found under independently authenticated account is missing."""

    def inspect_id(self, custodian: Custodian, worker_id: str) -> Observation:
        """Independently read immutable exact provider ID in the same account."""

    def journal_read(self, operation_id: str, name: str) -> Journal:
        """Return exact authorized durable reservation outcome, not in-memory state."""

    def mark_attempt_once(self, operation_id: str, name: str, custodian: Custodian) -> bool:
        """Atomic write-once attempt lock. Timeout/failure forbids forced retry."""

    def create_metadata_once(self, *, operation_id: str, custodian: Custodian,
                             payload: dict, verify_current) -> str:
        """One metadata-only request to the static endpoint, scoped to approved name.
        Reject any real existing resource, timeout/replay, and never retry. No route,
        version, resource binding, token, or any activation operations exist here."""

    def confirm_once(self, permanent_receipt: Prior, custodian: Custodian) -> None:
        """Remember a successful independently corroborated reservation durably."""


def project_provider_observation(*, account_sha256, exact_name, status, result,
                                 authenticated_not_found=False, independent_route_closure=False):
    """Project already authenticated provider metadata; this never performs an API call.

    A protected transport must independently verify the provider's not-found
    contract and correct account; an HTTP 404 alone is not self-authorizing.
    Zone routes are not implied absent by the Worker metadata.
    """
    need(match(HEX,account_sha256) and exact_name in NAMES and type(status) is int,
         "RESERVATION_PROVIDER_SCOPE_UNBOUND")
    if status == 404:
        need(authenticated_not_found is True and result is None,"RESERVATION_WORKER_NOT_CONFIRMED_ABSENT")
        return Observation(account_sha256,exact_name,"confirmed_absent")
    need(status == 200 and type(result) is dict and result.get("name") == exact_name
         and match(WORKER_ID,result.get("id")) and "deployed_on" in result,
         "RESERVATION_PROVIDER_RESPONSE_UNBOUND")
    sd=result.get("subdomain")
    refs=result.get("references")
    need(type(sd) is dict and type(sd.get("enabled")) is bool and type(sd.get("previews_enabled")) is bool
         and type(refs) is dict and set(refs) == set(REF_FIELDS)
         and all(type(refs[k]) is list for k in REF_FIELDS), "RESERVATION_PROVIDER_RESPONSE_UNBOUND")
    return Observation(account_sha256,exact_name,"present",result["id"],result["deployed_on"],sd["enabled"],
                       sd["previews_enabled"],not any(refs.values()),independent_route_closure is True)


def closed(observed, *, exact_name, account):
    need(type(observed) is Observation and observed.account_sha256 == account
         and observed.name == exact_name and observed.state == "present"
         and match(WORKER_ID,observed.worker_id) and observed.deployed_on is None
         and observed.subdomain_enabled is observed.previews_enabled is False
         and observed.references_empty is observed.no_routes_independently_verified is True,
         "RESERVATION_WORKER_NOT_VERIFIED_EMPTY")
    return observed


def absent(observed, *, exact_name, account):
    need(type(observed) is Observation and observed.account_sha256 == account
         and observed.name == exact_name and observed.state == "confirmed_absent"
         and all(value is None for value in (observed.worker_id,observed.deployed_on,observed.subdomain_enabled,
            observed.previews_enabled,observed.references_empty,observed.no_routes_independently_verified)),
         "RESERVATION_WORKER_NOT_CONFIRMED_ABSENT")


def redact(prior):
    return {"name":prior.name,
            "worker_id_sha256":digest(["DJC-EMPTY-WORKER-ID-V1",prior.account_sha256,prior.name,prior.worker_id]),
            "deployed":False,"previews_enabled":False,"subdomain_enabled":False,"routes_present":False}


def reserve_exact_three(*, ports: ProtectedPorts | None, now_ms):
    """No effect unless reviewed ports authenticate both custodians independently."""
    need(ports is not None,"RESERVATION_PROTECTED_PORTS_UNAVAILABLE")
    selected = plan_digest()
    started = now_ms()
    try:
        witness = ports.authorize(selected)
    except Exception:
        raise Refused("RESERVATION_EXACT_AUTHORITY_UNAVAILABLE") from None
    need(type(started) is int and started > 0 and type(witness) is Custodian
         and witness.plan_sha256 == selected and witness.because_exact_account_current is True
         and all(match(HEX,x) for x in (witness.account_sha256,witness.approval_sha256,
                                       witness.reader_principal_sha256,witness.writer_principal_sha256))
         and witness.reader_principal_sha256 != witness.writer_principal_sha256
         and witness.reader_permissions == READ and witness.writer_provider_permissions == PROVIDER_WRITE
         and witness.writer_allowed_scope == EFFECT_SCOPE
         and type(witness.expires_at_ms) is int and started < witness.expires_at_ms <= started+MAX_LEASE_MS,
         "RESERVATION_EXACT_AUTHORITY_UNAVAILABLE")
    operation = digest(["DJC-WATCH-EMPTY-WORKERS-RESERVATION-V1",witness.account_sha256,selected])
    remembered = {}
    last = started

    def current():
        nonlocal last
        try:
            actual = ports.authorize(selected)
        except Exception:
            raise Refused("RESERVATION_SCOPE_WITHDRAWN") from None
        now = now_ms()
        need(type(now) is int and last <= now < witness.expires_at_ms and actual == witness,
             "RESERVATION_SCOPE_WITHDRAWN")
        last = now

    def read(method, coordinate):
        current()
        try:
            answer = method(witness,coordinate)
        except Exception:
            raise Refused("RESERVATION_PROVIDER_READ_UNAVAILABLE") from None
        current()
        return answer

    # All three must pass before any write, even where an earlier exact receipt
    # already owns one name. An ambiguous journal never becomes known absence.
    for name in NAMES:
        current()
        try:
            prior = ports.journal_read(operation,name)
        except Exception:
            raise Refused("RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY") from None
        current()
        need(type(prior) is Journal and prior.state in ("unseen","confirmed"),
             "RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY")
        by_name = read(ports.inspect_name,name)
        if prior.state == "unseen":
            need(prior.prior is None,"RESERVATION_PRIOR_RECEIPT_UNBOUND")
            absent(by_name,exact_name=name,account=witness.account_sha256)
        else:
            old=prior.prior
            need(type(old) is Prior and (old.operation_id,old.account_sha256,old.name)
                 == (operation,witness.account_sha256,name) and match(WORKER_ID,old.worker_id),
                 "RESERVATION_PRIOR_RECEIPT_UNBOUND")
            immutable=closed(read(ports.inspect_id,old.worker_id),exact_name=name,account=witness.account_sha256)
            need(closed(by_name,exact_name=name,account=witness.account_sha256) == immutable
                 and immutable.worker_id == old.worker_id,"RESERVATION_PRIOR_RESOURCE_CHANGED")
            remembered[name]=old

    for name in NAMES:
        if name in remembered:
            continue
        absent(read(ports.inspect_name,name),exact_name=name,account=witness.account_sha256)
        current()
        try:
            marked = ports.mark_attempt_once(operation,name,witness)
        except Exception:
            raise Refused("RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY") from None
        need(marked is True,"RESERVATION_PRIOR_ATTEMPT_STATUS_ONLY")
        try:
            # Consumed attempt is retained even after caller cancellation or
            # lost response; only the lawful prior authority can reconcile it.
            absent(read(ports.inspect_name,name),exact_name=name,account=witness.account_sha256)
            current()
            worker_id=ports.create_metadata_once(operation_id=operation,custodian=witness,
                                                 payload=body(name),verify_current=current)
            need(match(WORKER_ID,worker_id),"RESERVATION_PROVIDER_RESPONSE_UNBOUND")
            by_name=closed(read(ports.inspect_name,name),exact_name=name,account=witness.account_sha256)
            by_id=closed(read(ports.inspect_id,worker_id),exact_name=name,account=witness.account_sha256)
            need(by_name == by_id and by_id.worker_id == worker_id,"RESERVATION_POST_READBACK_UNBOUND")
            permanent=Prior(operation,witness.account_sha256,name,worker_id)
            ports.confirm_once(permanent,witness)
            current()
        except Exception:
            raise Refused("RESERVATION_EFFECT_UNCERTAIN_STOP_STATUS_ONLY") from None
        remembered[name]=permanent

    current()
    need(len(remembered)==len(NAMES) and len({r.worker_id for r in remembered.values()})==len(NAMES),
         "RESERVATION_FINAL_SET_UNBOUND")
    for name,prior in remembered.items():
        by_id=closed(read(ports.inspect_id,prior.worker_id),exact_name=name,account=witness.account_sha256)
        need(by_id.worker_id == prior.worker_id,"RESERVATION_FINAL_SET_UNBOUND")
    return {"operation_id":operation,"plan_sha256":selected,"workers":[redact(remembered[name]) for name in NAMES],
            "execution_authorized":False,"activation_allowed":False}


if __name__ == "__main__":
    p=argparse.ArgumentParser(description="Print the credential-free, non-executable reservation plan.")
    p.add_argument("--dry-run",required=True,action="store_true")
    p.parse_args()
    print(json.dumps(dry_plan() | {"plan_sha256":plan_digest()},indent=2))

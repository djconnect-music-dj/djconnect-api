"""One private Broker version transfer; no networking or hosted wiring.

The authenticated adapter owns an exclusive provider scope fence and an
independent durable one-shot append. Cloudflare cannot commit atomically
with the token issuer. Any uncertain transfer is status-only, never reissue.
"""
from dataclasses import dataclass

from consume_watch_machine_production import Denied, canonical, decode, digest, fields, is_match, need
from private_version_requests import BROKER_SECRET, plan, plan_broker_custody
from read_watch_cloudflare_metadata import UUID
from read_private_stage_custody import load_pins


@dataclass(frozen=True)
class BrokerReceipt:
    operation_id: str
    version_id: str
    module_sha256: str
    activation_allowed: bool = False


def _validated(request, raw_pins, authority, expected, now, ports, client_pin):
    need(ports is not None, "PRIVATE_BROKER_WRITER_UNAVAILABLE")
    args = dict(authority=authority, expected=expected, now_ms=now)
    descriptor = plan_broker_custody(request, raw_pins, **args,
        capture_authenticated_recipient=ports.capture_authenticated_recipient,
        approved_client_id_sha256=client_pin)
    broker = next(x for x in plan(request, raw_pins, **args) if x.role == "watch_broker")
    need(descriptor.path == broker.path and descriptor.module_sha256 == broker.module_sha256,
         "PRIVATE_BROKER_TARGET_MISMATCH")
    # Same immutable recipient/Client ID may never receive a second attempt,
    # even if a candidate, approval, epoch or manifest changes.
    operation_id = digest(canonical(["DJC-WATCH-BROKER-CREDENTIAL-TRANSFER-V1", broker.path, client_pin]))
    before = load_pins(raw_pins, authority)
    prior_ids = frozenset(row["version_id"] for row in before["scripts"].values())
    return descriptor, broker, operation_id, prior_ids


def _readback(ports, descriptor, operation, expected, prior_ids):
    value = ports.read_private_version(descriptor, operation)
    fields(value, "version_id operation_id module_sha256 binding_name binding_type "
           "active_pointer_sha256 public_route_present preview_urls_present default_provider_egress",
           "PRIVATE_BROKER_READBACK_INVALID")
    need(is_match(UUID, value["version_id"]) and value["version_id"] not in prior_ids and value["operation_id"] == operation
         and value["module_sha256"] == descriptor.module_sha256 and value["binding_name"] == BROKER_SECRET
         and value["binding_type"] == "secret_text" and value["active_pointer_sha256"] == expected.active_pointer_sha256
         and value["public_route_present"] is value["preview_urls_present"] is value["default_provider_egress"] is False,
         "PRIVATE_BROKER_READBACK_INVALID")
    return BrokerReceipt(operation, value["version_id"], descriptor.module_sha256)


def stage_broker_secret(request, raw_pins, *, authority, expected, now_ms, ports=None,
                        approved_client_id_sha256=None, receive_once=None):
    """Transport uses only the checked versions?deploy=false operation.

    Trusted receive_once returns the provider Client ID and mutable bytearray from the
    already-authorized direct handoff; it must never implicitly mint, retry
    or reissue. The body encoder/transport may copy in RAM; clearing the
    mutable input is best-effort, not a claim about Python heap zeroization.
    """
    now = now_ms()
    descriptor, broker, operation, prior_ids = _validated(request, raw_pins, authority, expected, now, ports,
                                                approved_client_id_sha256)
    need(callable(receive_once), "PRIVATE_BROKER_DIRECT_HANDOFF_UNAVAILABLE")

    def current():
        at = now_ms()
        need(type(at) is int and now <= at < min(authority.valid_until_ms,descriptor.not_after_ms)
             and ports.holds_exact_scope(descriptor, authority, expected) is True,
             "PRIVATE_BROKER_SCOPE_STALE")

    current()
    # claim_once is an independently retained CAS and authenticates existence
    # of the active source/exclusive writer scope, not process-local locking.
    try:
        spent = ports.claim_once(operation, descriptor, authority, expected)
    except Exception:
        raise Denied("PRIVATE_BROKER_PRIOR_ATTEMPT_STATUS_ONLY") from None
    need(spent is True, "PRIVATE_BROKER_PRIOR_ATTEMPT_STATUS_ONLY")
    secret = None
    try:
        current()
        client_id, secret = receive_once()
        need(is_match(r"[a-f0-9]{32}\.access", client_id)
             and digest(client_id.encode("ascii")) == descriptor.approved_client_id_sha256,
             "PRIVATE_BROKER_HANDOFF_CLIENT_MISMATCH")
        need(type(secret) is bytearray and is_match(r"[A-Za-z0-9_=-]{32,512}", secret.decode("ascii")),
             "PRIVATE_BROKER_INVALID_HANDOFF")
        current()
        payload = decode(broker.payload)
        need(payload["bindings"] == [], "PRIVATE_BROKER_UNEXPECTED_INHERITANCE")
        payload["bindings"] = [{"name": BROKER_SECRET, "type": "secret_text", "text": secret.decode("ascii")}]
        payload["annotations"] = {"workers/tag": "broker-custody-" + operation}
        version = ports.create_private_version(broker.method, broker.path, canonical(payload), current)
        need(is_match(UUID, version), "PRIVATE_BROKER_CREATE_UNCERTAIN")
        current()
        receipt = _readback(ports, descriptor, operation, expected, prior_ids)
        need(receipt.version_id == version, "PRIVATE_BROKER_READBACK_INVALID")
        current()
        return receipt
    except Exception:
        raise Denied("PRIVATE_BROKER_EFFECT_OUTCOME_STATUS_ONLY") from None
    finally:
        if type(secret) is bytearray:
            secret[:] = b"\x00" * len(secret)


def inspect_broker_secret(request, raw_pins, *, authority, expected, now_ms, ports=None,
                          approved_client_id_sha256=None):
    """Reconcile a prior attempt by independent metadata, without its secret."""
    now = now_ms()
    descriptor, _, operation, prior_ids = _validated(request, raw_pins, authority, expected, now, ports,
                                           approved_client_id_sha256)
    need(ports.holds_exact_scope(descriptor, authority, expected) is True
         and ports.has_prior_attempt(operation, descriptor, authority) is True,
         "PRIVATE_BROKER_STATUS_UNBOUND")
    try:
        result = _readback(ports, descriptor, operation, expected, prior_ids)
        need(now <= now_ms() < descriptor.not_after_ms
             and ports.holds_exact_scope(descriptor, authority, expected) is True,
             "PRIVATE_BROKER_STATUS_UNBOUND")
        return result
    except Exception:
        raise Denied("PRIVATE_BROKER_EFFECT_OUTCOME_STATUS_ONLY") from None

"""Injectable private version-staging transaction; no provider transport or workflow hook.

The durable journal and effect adapter must enforce the same compare-only
fence and exact idempotency key before touching a provider. Nothing in this
module installs or provisions those independently controlled ports.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from consume_watch_machine_production import (
    COMMIT, DIGEST, ENVIRONMENT, MAX_BUNDLE, MAX_EVIDENCE, Denied, canonical,
    check_integrated_artifact, decode, digest, fields, is_match, need,
)


@dataclass(frozen=True)
class Request:
    inventory: bytes
    cloudflare_metadata: bytes
    package: bytes


@dataclass(frozen=True)
class Inputs:
    source: str
    inventory_sha256: str
    metadata_sha256: str
    artifact_sha256: str
    manifest_sha256: str
    rollback_digest: str
    approval_expires_at_ms: int


@dataclass(frozen=True)
class Authority:
    """From the protected verifier, never request JSON or Cloudflare output."""
    inputs: Inputs
    resource_scope_sha256: str
    independent_reader_identity_sha256: str
    independent_effect_identity_sha256: str
    reader_permissions: tuple
    effect_permissions: tuple
    valid_until_ms: int


@dataclass(frozen=True)
class PrivateState:
    resource_scope_sha256: str
    active_pointer_sha256: str
    version_pointer_sha256: str
    candidate_sha256: str | None
    private_version_set_sha256: str | None
    public_route_present: bool
    default_provider_egress: bool
    public_fallback: bool


@dataclass(frozen=True)
class ReadOnlyReceipt:
    """Never grants activation rights."""
    state: str
    operation_id: str
    artifact_sha256: str
    private_version_set_sha256: str
    activation_allowed: bool = False


class ProtectedPrivateStagePorts(Protocol):
    def verify_current(self, inputs: Inputs) -> Authority | None:
        """Authenticate exact accepted GitHub inventory + Cloudflare metadata receipts,
        current reviewed artifact, independently approved resource and rollback pins,
        and separate actual operation credentials/principals with minimum scopes."""

    def read_private(self, authority: Authority) -> PrivateState:
        """Independently read existing resources only; verify route/egress absence,
        immutable deployed pointer, and actual current private version-set receipt."""

    def reserve_once(self, operation_id: str, authority: Authority) -> bool:
        """Atomically persist an execution attempt; any prior or uncertain attempt
        returns false. Never clear a reservation to enable a retry after ambiguity."""

    def begin_effect_once(self, operation_id: str, authority: Authority) -> bool:
        """Atomically consume the durable effect slot under current custody
        and matching reservation, without provider transport."""

    def publish_private_versions(self, *, operation_id: str, authority: Authority,
            expected: PrivateState, package: bytes, verify_current) -> None:
        """One reviewed private version creation operation ONLY. No deployment
        pointer, routes, account/resource provisioning, provider sends or activation.
        Adapter must verify the exact operation, consumed effect slot, and its own
        independent read/lease fence at the transport handoff. A consumed slot
        alone never confers authority; no fallback to another provider."""

    def confirm_once(self, operation_id: str, state: PrivateState, authority: Authority) -> None:
        """Retain the external verification. An unconfirmed write is status-only."""


READ_SCOPE = ("exact_private_metadata_read",)
EFFECT_SCOPE = ("exact_private_version_create",)
FRESH_MAX_MS = 5 * 60 * 1000


def parse(request, now):
    need(type(request) is Request and all(type(x) is bytes for x in
         (request.inventory, request.cloudflare_metadata, request.package))
         and 0 < len(request.inventory) <= MAX_EVIDENCE
         and 0 < len(request.cloudflare_metadata) <= MAX_EVIDENCE
         and 0 < len(request.package) <= MAX_BUNDLE, "PRIVATE_STAGE_INPUTS_UNAVAILABLE")
    prior = decode(request.inventory)
    meta = decode(request.cloudflare_metadata)
    fields(prior, "schema_version kind manifest_id core_manifest_sha manifest_sha256 relay environment "
           "consumer_workflow_sha inventory_run_id inventory_run_attempt rollback_digest custody_metadata_digest "
           "expires_at_ms provider_inventory_verified activation_allowed next_gate", "PRIVATE_STAGE_INVENTORY_FIELDS")
    fields(meta, "schema_version kind environment inventory_sha256 metadata_plan_sha256 checks route_activation_verified "
           "service_credential_custody_verified provider_effect_adapter_available activation_allowed", "PRIVATE_STAGE_METADATA_FIELDS")
    need(prior["kind"] == "watch_machine_exact_git_evidence_inventory_v1"
         and meta["kind"] == "watch_machine_exact_cloudflare_metadata_v1"
         and type(prior["schema_version"]) is int and prior["schema_version"] == 1
         and type(meta["schema_version"]) is int and meta["schema_version"] == 1
         and prior["environment"] == meta["environment"] == ENVIRONMENT
         and prior["activation_allowed"] is meta["activation_allowed"] is False
         and meta["route_activation_verified"] is meta["service_credential_custody_verified"] is
             meta["provider_effect_adapter_available"] is False
         and meta["inventory_sha256"] == digest(request.inventory)
         and is_match(DIGEST,meta["metadata_plan_sha256"]) and meta["metadata_plan_sha256"] == prior["custody_metadata_digest"]
         and meta["checks"] == ["exact_access_application","exact_machine_policy","exact_d1_identity",
                                "exact_worker_versions","exact_service_and_owner_bindings"],
         "PRIVATE_STAGE_INVENTORIES_UNBOUND")
    relay = prior["relay"]
    fields(relay, "source_sha artifact_id artifact_zip_sha256 artifact_runnable_sha256 final_run_id final_run_attempt "
           "builder_run_id builder_run_attempt builder_workflow_sha builder_workflow_blob","PRIVATE_STAGE_ARTIFACT_FIELDS")
    expires = prior["expires_at_ms"]
    need(type(expires) is int and now < expires and is_match(COMMIT,relay["source_sha"])
         and is_match(DIGEST,prior["manifest_sha256"]) and is_match(DIGEST,prior["rollback_digest"])
         and prior["rollback_digest"] != "0"*64 and
         relay["artifact_runnable_sha256"] == digest(request.package), "PRIVATE_STAGE_EXACT_ARTIFACT_UNBOUND")
    check_integrated_artifact(request.package, relay)
    return Inputs(relay["source_sha"],digest(request.inventory),digest(request.cloudflare_metadata),
                  relay["artifact_runnable_sha256"],prior["manifest_sha256"],prior["rollback_digest"],expires)


def exact_state(value, authority):
    need(type(value) is PrivateState and value.resource_scope_sha256 == authority.resource_scope_sha256
         and value.active_pointer_sha256 == authority.inputs.rollback_digest
         and is_match(DIGEST,value.version_pointer_sha256)
         and value.public_route_present is value.default_provider_egress is value.public_fallback is False
         and ((value.candidate_sha256 is None and value.private_version_set_sha256 is None)
              or is_match(DIGEST,value.candidate_sha256) and is_match(DIGEST,value.private_version_set_sha256)),
         "PRIVATE_STAGE_APPROVED_PRIVATE_SCOPE_UNAVAILABLE")
    return value


def stage_private(request: Request, *, ports: ProtectedPrivateStagePorts | None, now_ms) -> ReadOnlyReceipt:
    """Run only with an independently authenticated, causally fenced adapter.

    If any check fails after reservation, do not release or retry that attempt.
    A later invocation can read exact retention, but cannot repeat the write.
    """
    need(ports is not None, "PRIVATE_STAGE_PROTECTED_PORTS_UNAVAILABLE")
    started = now_ms()
    need(type(started) is int and started > 0, "PRIVATE_STAGE_CLOCK_INVALID")
    inputs = parse(request,started)
    try:
        authority = ports.verify_current(inputs)
    except Exception:
        raise Denied("PRIVATE_STAGE_INDEPENDENT_AUTHORITIES_UNAVAILABLE") from None
    need(type(authority) is Authority and authority.inputs == inputs
         and all(is_match(DIGEST,v) and v != "0"*64 for v in (authority.resource_scope_sha256,
             authority.independent_reader_identity_sha256,authority.independent_effect_identity_sha256))
         and authority.independent_reader_identity_sha256 != authority.independent_effect_identity_sha256
         and authority.reader_permissions == READ_SCOPE and authority.effect_permissions == EFFECT_SCOPE
         and type(authority.valid_until_ms) is int
         and started < authority.valid_until_ms <= min(started+FRESH_MAX_MS,inputs.approval_expires_at_ms),
         "PRIVATE_STAGE_INDEPENDENT_AUTHORITIES_UNAVAILABLE")
    operation = digest(canonical(["DJC-WATCH-PRIVATE-STAGE-V1",inputs.source,inputs.manifest_sha256,
        inputs.artifact_sha256,authority.resource_scope_sha256,inputs.rollback_digest]))
    last = started

    def current():
        nonlocal last
        at = now_ms()
        try:
            actual = ports.verify_current(inputs)
        except Exception:
            raise Denied("PRIVATE_STAGE_AUTHORITY_WITHDRAWN") from None
        need(type(at) is int and last <= at < authority.valid_until_ms
             and actual == authority,"PRIVATE_STAGE_AUTHORITY_WITHDRAWN")
        last = at

    def read():
        current()
        try:
            state = ports.read_private(authority)
        except Exception:
            raise Denied("PRIVATE_STAGE_APPROVED_PRIVATE_SCOPE_UNAVAILABLE") from None
        value = exact_state(state,authority)
        current()
        return value

    before = read()
    if before.candidate_sha256 == inputs.artifact_sha256:
        return ReadOnlyReceipt("already_private",operation,inputs.artifact_sha256,before.private_version_set_sha256)
    need(before.candidate_sha256 is None,"PRIVATE_STAGE_DIFFERENT_PRIVATE_CANDIDATE_PRESENT")
    current()
    try:
        reserved = ports.reserve_once(operation,authority)
    except Exception:
        raise Denied("PRIVATE_STAGE_PRIOR_ATTEMPT_STATUS_ONLY") from None
    need(reserved is True,"PRIVATE_STAGE_PRIOR_ATTEMPT_STATUS_ONLY")
    # Lease and authoritative private pointer / closed-scope compare even if
    # inventory or approval changes while the single-use attempt is acquired.
    need(read() == before,"PRIVATE_STAGE_PRIVATE_STATE_CHANGED")
    try:
        begun = ports.begin_effect_once(operation, authority)
    except Exception:
        raise Denied("PRIVATE_STAGE_PRIOR_ATTEMPT_STATUS_ONLY") from None
    need(begun is True, "PRIVATE_STAGE_PRIOR_ATTEMPT_STATUS_ONLY")
    # Consuming the slot is not a provider permit. If authority or state
    # shifted while burning it, the operation remains spent with no send.
    need(read() == before,"PRIVATE_STAGE_PRIVATE_STATE_CHANGED")
    try:
        ports.publish_private_versions(operation_id=operation,authority=authority,expected=before,
                                        package=request.package,verify_current=current)
        after = read()
        need(after.candidate_sha256 == inputs.artifact_sha256
             and after.version_pointer_sha256 != before.version_pointer_sha256,
             "PRIVATE_STAGE_EXACT_PRIVATE_VERSION_SET_MISSING")
        ports.confirm_once(operation,after,authority)
        current()
    except Exception:
        # Fixed safe reply; assume the effect may have happened. No retries,
        # no further writes, and no unapproved rollbacks by this seam.
        raise Denied("PRIVATE_STAGE_EFFECT_OUTCOME_UNCERTAIN") from None
    return ReadOnlyReceipt("staged_private",operation,inputs.artifact_sha256,after.private_version_set_sha256)

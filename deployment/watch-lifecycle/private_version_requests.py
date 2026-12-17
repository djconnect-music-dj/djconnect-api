"""Plan two dormant Watch Worker uploads from an exact, closed artifact.

There is no network transport, scope discovery, credential, or apply entry point.
The protected executor must still obtain its separate scoped writer, exclusive
custody and a durable one-use attempt before sending either request.
"""
from base64 import b64encode
from dataclasses import dataclass, field
from io import BytesIO
from tarfile import open as open_tar

from consume_watch_machine_production import DIGEST, canonical, digest, fields, is_match, need
from read_private_stage_content import MAX_MODULE, PRIVATE_MODULES
from read_private_stage_custody import load_pins
from read_watch_cloudflare_metadata import PREFIX
from stage_watch_machine_private import Authority, EFFECT_SCOPE, FRESH_MAX_MS, READ_SCOPE, Request, exact_state, parse

_PRIVATE_WORKERS = {
    "watch_authority": "djc-watch-machine-authority",
    "watch_broker": "djc-watch-machine-broker",
}


@dataclass(frozen=True)
class PlannedRequest:
    role: str
    method: str
    path: str = field(repr=False)
    payload: bytes = field(repr=False)
    payload_sha256: str
    module_sha256: str
    activation_allowed: bool = False


def plan(request: Request, raw_pins: bytes, *, authority: Authority, expected, now_ms: int):
    """No effect: plans two version creations, leaving routing and rollout untouched."""
    need(type(authority) is Authority and type(now_ms) is int and type(authority.valid_until_ms) is int
         and 0 < now_ms < authority.valid_until_ms <= now_ms+FRESH_MAX_MS
         and authority.reader_permissions == READ_SCOPE and authority.effect_permissions == EFFECT_SCOPE
         and all(is_match(DIGEST, value) and value != "0"*64 for value in (
             authority.independent_reader_identity_sha256, authority.independent_effect_identity_sha256))
         and authority.independent_reader_identity_sha256 != authority.independent_effect_identity_sha256,
         "PRIVATE_VERSION_PLAN_AUTHORITY_UNAVAILABLE")
    inputs = parse(request, now_ms)
    need(authority.inputs == inputs and authority.valid_until_ms <= inputs.approval_expires_at_ms,
         "PRIVATE_VERSION_PLAN_EXACT_ARTIFACT_UNBOUND")
    observed = exact_state(expected, authority)
    need(observed.candidate_sha256 is None, "PRIVATE_VERSION_PLAN_ALREADY_RETAINED")
    pins = load_pins(raw_pins,authority)
    workers = pins["scripts"]
    for role, name in _PRIVATE_WORKERS.items():
        need(workers[role]["script"] == name, "PRIVATE_VERSION_PLAN_WRONG_PRIVATE_ROLE")
    modules = {}
    wanted = frozenset(PRIVATE_MODULES.values())
    with open_tar(fileobj=BytesIO(request.package), mode="r|gz") as archive:
        for member in archive:
            if member.name not in wanted:
                continue
            need(0 < member.size <= MAX_MODULE, "PRIVATE_VERSION_PLAN_MODULE_TOO_LARGE")
            with archive.extractfile(member) as content:
                modules[member.name] = content.read(MAX_MODULE+1)
    need(set(modules) == wanted, "PRIVATE_VERSION_PLAN_MODULES_MISSING")
    results = []
    account = pins["account_id"]
    for role, name in PRIVATE_MODULES.items():
        raw = modules[name]
        need(0 < len(raw) <= MAX_MODULE, "PRIVATE_VERSION_PLAN_MODULE_TOO_LARGE")
        body = canonical({"main_module":name,"bindings":[],"compatibility_date":"2026-06-20",
            "compatibility_flags":["nodejs_compat"],"modules":[{"name":name,
                "content_type":"application/javascript+module","content_base64":b64encode(raw).decode("ascii")}]})
        path = f"{PREFIX}/accounts/{account}/workers/workers/{workers[role]['worker_id']}/versions?deploy=false"
        results.append(PlannedRequest(role,"POST",path,body,digest(body),digest(raw)))
    return tuple(results)


BROKER_SECRET = "WATCH_MACHINE_BROKER_ACCESS_CLIENT_SECRET"


@dataclass(frozen=True)
class BrokerCustodyPreflight:
    """No plaintext, provider body, secret operation, or activation authority."""
    role: str
    method: str
    path: str = field(repr=False)
    binding_name: str
    binding_type: str
    approved_client_id_sha256: str
    module_sha256: str
    recipient_plan_sha256: str
    not_after_ms: int
    activation_allowed: bool = False


def plan_broker_custody(request, raw_pins, *, authority, expected, now_ms,
                        capture_authenticated_recipient=None, approved_client_id_sha256=None):
    """Use only the existing private-stage candidate path, never /secrets.

    The capture port is intentionally absent from the hosted entrypoint. Once
    installed it must authenticate current independently approved Access Client
    ID, one disabled-preview Broker resource and direct non-logging custody.
    Secret bytes must never reach this planner or its output.
    """
    need(callable(capture_authenticated_recipient), "PRIVATE_BROKER_CUSTODY_ADAPTER_UNAVAILABLE")
    need(is_match(DIGEST, approved_client_id_sha256) and approved_client_id_sha256 != "0"*64,
         "PRIVATE_BROKER_CUSTODY_CLIENT_PIN_MISSING")
    planned = plan(request, raw_pins, authority=authority, expected=expected, now_ms=now_ms)
    pin = load_pins(raw_pins, authority)
    broker = next(item for item in planned if item.role == "watch_broker")
    account_id = pin["account_id"]
    worker_id = pin["scripts"]["watch_broker"]["worker_id"]
    try:
        witness = capture_authenticated_recipient(authority, expected, broker.module_sha256)
    except Exception:
        need(False, "PRIVATE_BROKER_CUSTODY_WITNESS_UNAVAILABLE")
    fields(witness, "kind account_id worker_id source_sha module_sha256 rollback_sha256 "
           "client_id client_id_sha256 transport activation_allowed not_after_ms",
           "PRIVATE_BROKER_CUSTODY_WITNESS_INVALID")
    need(witness["kind"] == "watch_machine_broker_recipient_scope_v1"
         and witness["account_id"] == account_id and witness["worker_id"] == worker_id
         and witness["source_sha"] == authority.inputs.source
         and witness["module_sha256"] == broker.module_sha256
         and witness["rollback_sha256"] == expected.active_pointer_sha256
         and is_match(r"[a-f0-9]{32}\.access", witness["client_id"])
         and witness["client_id"] != "0"*32+".access"
         and witness["client_id_sha256"] == approved_client_id_sha256 == digest(witness["client_id"].encode("ascii"))
         and witness["transport"] == "direct_private_version_only"
         and witness["activation_allowed"] is False and type(witness["not_after_ms"]) is int
         and now_ms < witness["not_after_ms"] <= authority.valid_until_ms,
         "PRIVATE_BROKER_CUSTODY_WITNESS_INVALID")
    need(broker.method == "POST"
         and broker.path == f"{PREFIX}/accounts/{account_id}/workers/workers/{worker_id}/versions?deploy=false",
         "PRIVATE_BROKER_CUSTODY_VERSION_TARGET_INVALID")
    return BrokerCustodyPreflight(broker.role, broker.method, broker.path, BROKER_SECRET, "secret_text",
                                  witness["client_id_sha256"], broker.module_sha256,
                                  digest(canonical(witness)), witness["not_after_ms"])

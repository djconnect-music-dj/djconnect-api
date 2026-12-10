"""Pure first-bootstrap capture schema; no credentials, network or approval path.

A protected independent reader supplies authenticated provider data plus an
externally held exclusive fence. A provider GET or a caller JSON flag is not
authority and is not accepted as a fence or a complete provider inventory.
"""
from dataclasses import dataclass

from consume_watch_machine_production import DIGEST, canonical, digest, is_match, need
from plan_empty_watch_bootstrap import EMPTY, target_plan
from reserve_private_worker_names import NAMES, REF_FIELDS, WORKER_ID, match

MAX_FENCE_MS = 5_000


@dataclass(frozen=True)
class EmptyReadFence:
    account_scope_sha256: str
    reader_principal_sha256: str
    writer_principal_sha256: str
    exclusive_control_epoch_sha256: str
    route_and_domain_observation_sha256: str
    observed_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True)
class EmptyWorkerRead:
    # Provider object plus independently checked, complete lists. A partial
    # page, unexpected 404, or only the latest item may not be marked complete.
    worker: dict
    versions: tuple
    deployments: tuple
    namespaces: tuple
    triggers: tuple
    complete: bool


def qualified_fence(fence, *, account, now):
    need(type(fence) is EmptyReadFence and fence.account_scope_sha256 == account
         and all(is_match(DIGEST, x) and x != "0"*64 for x in
                 (fence.reader_principal_sha256, fence.writer_principal_sha256,
                  fence.exclusive_control_epoch_sha256, fence.route_and_domain_observation_sha256))
         and fence.reader_principal_sha256 != fence.writer_principal_sha256
         and all(type(x) is int for x in (now,fence.observed_at_ms,fence.expires_at_ms))
         and 0 < fence.observed_at_ms <= now < fence.expires_at_ms <= fence.observed_at_ms + MAX_FENCE_MS,
         "BOOTSTRAP_CAPTURE_FENCE_NOT_CURRENT")


def require_empty(data, name, identity):
    need(type(data) is EmptyWorkerRead and data.complete is True
         and all(type(v) is tuple and not v for v in
                 (data.versions, data.deployments, data.namespaces, data.triggers)),
         "BOOTSTRAP_CAPTURE_INCOMPLETE_OR_OCCUPIED")
    row=data.worker
    need(type(row) is dict and row.get("name") == name and row.get("id") == identity
         and "deployed_on" in row and row["deployed_on"] is None,
         "BOOTSTRAP_CAPTURE_WORKER_IDENTITY_OR_DEPLOYMENT")
    sub,refs=row.get("subdomain"),row.get("references")
    need(type(sub) is dict and sub.get("enabled") is False and sub.get("previews_enabled") is False
         and type(refs) is dict and set(refs) == set(REF_FIELDS)
         and all(type(v) is list and not v for v in refs.values()),
         "BOOTSTRAP_CAPTURE_WORKER_EXPOSED_OR_REFERENCED")


def capture_closed_targets(*, account_id, worker_ids, capture_fence, read_exact, now_ms):
    """Call only from an independently protected reader; never from an effect request.

    `capture_fence()` attests an already held exclusive route/write fence and
    comprehensive no-route/domain/preview/egress observation. `read_exact()`
    fetches one exact reserved identity and complete version/deployment,
    namespace, and trigger results, no fallback. No port supplied here.
    """
    need(match(WORKER_ID,account_id) and type(worker_ids) is tuple and len(worker_ids) == len(NAMES)
         and all(match(WORKER_ID,x) for x in worker_ids) and len(set(worker_ids)) == len(NAMES)
         and all(callable(p) for p in (capture_fence,read_exact,now_ms)),
         "BOOTSTRAP_CAPTURE_PINS_OR_PORTS_UNAVAILABLE")
    account=digest(canonical(["DJC-WATCH-RESERVATION-ACCOUNT-V1",account_id]))
    last=0
    fence=None

    def current():
        nonlocal fence,last
        value=capture_fence()
        now=now_ms()
        qualified_fence(value,account=account,now=now)
        need(last <= now and (fence is None or value == fence),"BOOTSTRAP_CAPTURE_FENCE_CHANGED")
        fence,last=value,now

    current()
    workers=[]
    for name,identity in zip(NAMES,worker_ids,strict=True):
        current()
        state=read_exact(account_id,identity,name)
        current()
        require_empty(state,name,identity)
        workers.append({"name":name,"worker_id":identity,"closed":EMPTY})
    current()
    raw=canonical({"schema_version":1,"kind":"watch_empty_metadata_readback_v1",
                   "account_scope_sha256":account,"no_routes_observation_sha256":fence.route_and_domain_observation_sha256,
                   "workers":workers})+b"\n"
    target_plan(raw)
    return raw

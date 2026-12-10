"""Private first deployment only. No CLI, default credentials or live ports."""
from __future__ import annotations

from base64 import b64encode
from dataclasses import dataclass, field
import http.client
from io import BytesIO
import ssl
import tarfile

from consume_watch_machine_production import canonical, decode, digest, need, is_match
from plan_empty_watch_bootstrap import EMPTY, target_plan
from read_denied_bootstrap_intent import read_bound_intent, verify_protected_entry

SCOPE = "WATCH_DENIED_FIRST_PRIVATE_DEPLOY_V1"
TAG = "djc-watch-denied-sqlite-v1"
ACCOUNT = r"[a-f0-9]{32}"
UUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
SHA = r"[a-f0-9]{64}"
TOKEN = r"[A-Za-z0-9._~-]{16,512}"
MAX_LEASE = 60_000
HOST = "api.cloudflare.com"


@dataclass(frozen=True)
class Approval:
    # Accepted only from independent authenticated current protected authority.
    intent_digest: str
    operator_principal: str
    reader_principal: str
    writer_principal: str
    owner_approval_digest: str
    protected_core_manifest_digest: str
    scope: str
    expires_at_ms: int


@dataclass(frozen=True)
class Closed:
    worker_id: str
    name: str
    account_scope_sha256: str
    versions: tuple[str, ...]
    active_version: str | None
    deployment_id: str | None
    module_sha256: str | None
    namespace_id: str | None
    sqlite_class: str | None
    migration_tag: str | None
    no_routes_previews_or_external_egress: bool
    no_bindings_empty_state: bool
    exclusive_control_current: bool


@dataclass(frozen=True)
class Lease:
    account_id: str = field(repr=False)
    bearer: str = field(repr=False)
    worker_id: str
    intent_digest: str
    writer_principal: str
    spend_slot: str
    expires_at_ms: int


def _request_body(member, klass, code):
    return canonical({"bindings":[],"compatibility_date":"2026-06-20",
        "compatibility_flags":["nodejs_compat"],"main_module":member,
        "modules":[{"name":member,"content_base64":b64encode(code).decode("ascii"),
                    "content_type":"application/javascript+module"}],
        "migrations":{"new_tag":TAG,"new_sqlite_classes":[klass]}})


def _identifier(pattern,value):
    return is_match(pattern,value) and set(value) != {"0"} and value != "00000000-0000-0000-0000-000000000000"


def _post(lease, *, request, current, connect):
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    con=connect(HOST,443,timeout=5,context=context)
    try:
        con.connect()
        current()
        con.request("POST",f"/client/v4/accounts/{lease.account_id}/workers/workers/{lease.worker_id}/versions?deploy=true",
            body=request,headers={"Authorization":"Bearer "+lease.bearer,"Content-Type":"application/json",
                       "Accept":"application/json","Accept-Encoding":"identity","Connection":"close"})
        res=con.getresponse()
        need(res.status in (200,201) and res.getheader("Content-Encoding","identity") == "identity"
             and res.getheader("Content-Type","").split(";")[0] == "application/json","BOOTSTRAP_EFFECT_UNKNOWN")
        raw=res.read(65537)
        need(0 < len(raw) <= 65536,"BOOTSTRAP_EFFECT_UNKNOWN")
        row=decode(raw)
        need(type(row) is dict and row.get("success") is True and row.get("errors")==[]
             and type(row.get("result")) is dict and _identifier(UUID,row["result"].get("id")),
             "BOOTSTRAP_EFFECT_UNKNOWN")
        return row["result"]["id"]
    finally:
        con.close()


def execute_review(*, gh, requested, target_bytes, effects=None, now_ms,
                   connect=http.client.HTTPSConnection):
    """Effects must authenticate actual authority, route closure, fresh state and a no-retry journal.

    Interface only: authorize(intent_digest), read(actor, target), journal(slot),
    burn_once(slot, actor), claim(actor, slot, worker_id), confirm_once(slot, closed, actor).
    Claim grants only the exact account-scoped Worker version permission; the
    trusted broker, not user input, restricts it to these two per-role POSTs.
    Any observed prior attempt blocks execution; mixed results require separate
    protected reconciliation with no automatic resume.
    """
    need(effects is not None, "BOOTSTRAP_PROTECTED_FIRST_DEPLOY_CUSTODY_UNAVAILABLE")
    # Evaluate the hosted qualification at this effect entry, independently
    # of any earlier workflow job or caller-supplied digest.
    preflight=verify_protected_entry(gh,requested,now_ms())
    owner,pins,data=read_bound_intent(gh,requested,now_ms(),download=True)
    no_egress_proof_sha256=preflight["qualification_receipt_sha256"]
    need(preflight["owner_manifest_sha256"]==requested["core_manifest_sha256"]
         and no_egress_proof_sha256==owner["no_egress_proof_sha256"],
         "BOOTSTRAP_EFFECT_QUALIFICATION_UNBOUND")
    target,workers=target_plan(target_bytes)
    account=target["account_scope_sha256"]
    need(account is not None and target["no_routes_observation_sha256"] is not None
         and all(canonical(r["closed"]) == canonical(EMPTY) for r in workers)
         and _identifier(SHA,no_egress_proof_sha256), "BOOTSTRAP_UNBOUND_FIRST_DEPLOY_SCOPE")
    need(owner["provider_capture_sha256"]==digest(target_bytes) and
         owner["no_egress_proof_sha256"]==no_egress_proof_sha256, "BOOTSTRAP_OWNER_INTENT_EVIDENCE_CHANGED")
    selected={role+".mjs":(sha,klass) for role,sha,klass in pins.modules}
    with tarfile.open(fileobj=BytesIO(data),mode="r|gz") as archive:
        code={item.name.removeprefix("./"):archive.extractfile(item).read()
               for item in archive if item.name.removeprefix("./") in selected}
    intent=digest(canonical([SCOPE,pins.sha,pins.zip_sha256,digest(target_bytes),no_egress_proof_sha256,TAG,
                              [[m,sha,klass] for m,(sha,klass) in selected.items()]]))
    need(owner["executor_intent_sha256"]==intent,"BOOTSTRAP_OWNER_INTENT_EFFECT_MISMATCH")
    approved=effects.authorize(intent)
    start=now_ms()
    need(type(approved) is Approval and approved.intent_digest==intent and approved.scope==SCOPE
         and approved.protected_core_manifest_digest==requested["core_manifest_sha256"]
         and approved.owner_approval_digest==owner["authorization"]["owner_receipt_sha256"]
         and type(start) is int and type(approved.expires_at_ms) is int
         and 0 < start < approved.expires_at_ms <= min(start+MAX_LEASE,owner["authorization"]["expires_at_ms"])
         and all(_identifier(SHA,x) for x in (approved.operator_principal,approved.writer_principal,
                                    approved.reader_principal,approved.owner_approval_digest,approved.protected_core_manifest_digest))
         and len({approved.operator_principal,approved.writer_principal,approved.reader_principal})==3,
         "BOOTSTRAP_FIRST_DEPLOY_NOT_APPROVED")
    last=start
    def current(lease=None):
        nonlocal last
        actual=effects.authorize(intent)
        now=now_ms()
        need(type(now) is int and last <= now < approved.expires_at_ms and actual==approved
             and (lease is None or now < lease.expires_at_ms), "BOOTSTRAP_CURRENT_AUTHORITY_WITHDRAWN")
        last=now

    def observe(row):
        current()
        state=effects.read(approved,row)
        current()
        need(type(state) is Closed and (state.worker_id,state.name,state.account_scope_sha256)==
             (row["worker_id"],row["name"],account) and state.exclusive_control_current is True
             and state.no_routes_previews_or_external_egress is True and state.no_bindings_empty_state is True,
             "BOOTSTRAP_INDEPENDENT_CLOSURE_UNAVAILABLE")
        return state

    def empty(row):
        state=observe(row)
        need(state.versions==() and all(x is None for x in (state.active_version,state.deployment_id,
             state.module_sha256,state.namespace_id,state.sqlite_class,state.migration_tag)),
             "BOOTSTRAP_WORKER_NOT_VERIFIED_EMPTY")

    slots=[digest(canonical([SCOPE,account,r["worker_id"]])) for r in workers[:2]]
    for slot in slots:
        current()
        need(effects.journal(slot)=="unseen","BOOTSTRAP_PREVIOUS_ATTEMPT_STATUS_ONLY")
    def require_transition_fence(index):
        # The independent reader must attest that its exclusive route and writer
        # fence remains held, not just report successive Cloudflare snapshots.
        for earlier, state in zip(workers[:index], retained, strict=True):
            need(observe(earlier)==state,"BOOTSTRAP_PRIOR_WORKER_CHANGED")
        for pending in workers[index:]:
            empty(pending)

    retained=[]
    namespaces=set()
    for i, (row, slot, (member,(sha,klass))) in enumerate(zip(workers[:2],slots,selected.items())):
        require_transition_fence(i)
        current()
        try:
            need(effects.burn_once(slot,approved) is True,"BOOTSTRAP_NO_RETRY_JOURNAL_UNAVAILABLE")
            empty(row)
            lease=effects.claim(approved,slot,row["worker_id"])
            need(type(lease) is Lease and _identifier(ACCOUNT,lease.account_id)
                 and is_match(TOKEN,lease.bearer)
                 and digest(canonical(["DJC-WATCH-RESERVATION-ACCOUNT-V1",lease.account_id]))==account
                 and (lease.spend_slot,lease.worker_id,lease.intent_digest,lease.writer_principal)==
                    (slot,row["worker_id"],intent,approved.writer_principal)
                 and type(lease.expires_at_ms) is int and lease.expires_at_ms<=approved.expires_at_ms,
                 "BOOTSTRAP_SCOPED_WRITE_CUSTODY_UNAVAILABLE")
            def just_before_send():
                require_transition_fence(i)
                current(lease)

            current(lease)
            version=_post(lease,request=_request_body(member,klass,code[member]),
                          current=just_before_send,connect=connect)
            state=observe(row)
            need(state.versions==(version,) and state.active_version==version and
                 _identifier(UUID,state.deployment_id) and _identifier(ACCOUNT,state.namespace_id)
                 and state.namespace_id not in namespaces
                 and (state.module_sha256,state.sqlite_class,state.migration_tag)==(sha,klass,TAG),
                 "BOOTSTRAP_POSTDEPLOY_READBACK_UNBOUND")
            need(effects.confirm_once(slot,state,approved) is True,"BOOTSTRAP_NO_RETRY_CONFIRMATION_UNAVAILABLE")
            empty(workers[2])
            retained.append(state)
            namespaces.add(state.namespace_id)
        except Exception:
            raise ValueError("BOOTSTRAP_EFFECT_UNCERTAIN_STOP_STATUS_ONLY") from None
    for row,state in zip(workers[:2],retained):
        need(observe(row)==state,"BOOTSTRAP_FINAL_READBACK_CHANGED")
    empty(workers[2])
    return {"intent_sha256":intent,"staged_roles":[row["name"] for row in workers[:2]],
            "receipt_digests":[digest(canonical([s.worker_id,s.active_version,s.deployment_id,s.namespace_id]))
                               for s in retained],
            "edge_changed":False,"activation_allowed":False}

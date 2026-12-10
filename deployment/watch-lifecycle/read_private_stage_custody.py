"""Cloudflare metadata reconciliation for the protected private-stage reader only.

Exact GETs are corroboration, not proofs of current deployment, route absence,
credential custody or exact candidate source. Those things must come from an
independently authenticated, current exclusive control-plane fence. No effect port.
"""
from __future__ import annotations

from dataclasses import dataclass
from http.client import HTTPSConnection

from consume_watch_machine_production import Denied, DIGEST, canonical, decode, digest, fields, is_match, need
from read_watch_cloudflare_metadata import ACCOUNT, UUID, SCRIPT, FixedRead
from stage_watch_machine_private import Authority, PrivateState

MAX_PLAN = 16_384
ROLES = ("api", "watch_authority", "watch_broker", "watch_edge")
MAX_FENCE_MS = 5_000


@dataclass(frozen=True)
class RetainedVersion:
    role: str
    version_id: str
    provider_etag: str


@dataclass(frozen=True)
class CustodyFence:
    """The protected capture port authenticates these, not requester JSON."""
    pin_digest: str
    candidate_sha256: str | None
    private_versions: tuple[RetainedVersion, ...]
    current_active_pointer_sha256: str
    declaration_current: bool
    scoped_reader_identity_sha256: str
    scoped_effect_identity_sha256: str
    exclusive_owner_lock_sha256: str
    observed_at_ms: int
    expires_at_ms: int
    # Covers closed full zone/custom-domain/route and external binding scope,
    # held across every GET. A workers.dev value alone cannot populate it.
    independently_verified_isolation_sha256: str


def load_pins(raw, authority):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_PLAN and digest(raw) == authority.resource_scope_sha256,
         "PRIVATE_STAGE_CLOUDFLARE_RESOURCE_PINS_UNBOUND")
    p = decode(raw)
    fields(p,"schema_version kind account_id scripts isolation_sha256","PRIVATE_STAGE_CLOUDFLARE_RESOURCE_FIELDS")
    need(type(p["schema_version"]) is int and p["schema_version"] == 1
         and p["kind"] == "watch_machine_private_stage_custody_pins_v1"
         and all(is_match(r,x) and set(x) != {"0"} for r,x in
                 ((ACCOUNT,p["account_id"]),(DIGEST,p["isolation_sha256"])))
         and type(p["scripts"]) is dict and set(p["scripts"]) == set(ROLES),
         "PRIVATE_STAGE_CLOUDFLARE_RESOURCE_FIELDS")
    for item in p["scripts"].values():
        fields(item,"script worker_id deployment_id version_id","PRIVATE_STAGE_CLOUDFLARE_SCRIPT_FIELDS")
        need(is_match(SCRIPT,item["script"]) and is_match(ACCOUNT,item["worker_id"])
             and not {"dev","preview","legacy"}.intersection(item["script"].split("-"))
             and ((item["deployment_id"] is None and item["version_id"] is None)
                  or all(is_match(UUID,item[k]) for k in ("deployment_id","version_id"))),
             "PRIVATE_STAGE_CLOUDFLARE_SCRIPT_FIELDS")
    for k in ("script","worker_id","deployment_id","version_id"):
        defined=[w[k] for w in p["scripts"].values() if w[k] is not None]
        need(len(set(defined)) == len(defined),"PRIVATE_STAGE_CLOUDFLARE_SCRIPT_ALIAS")
    need(digest(canonical(["DJC-WATCH-PRIVATE-ROLLBACK-POINTER-V1",p["account_id"],p["scripts"]]))
         == authority.inputs.rollback_digest, "PRIVATE_STAGE_CLOUDFLARE_ROLLBACK_POINTER_UNBOUND")
    return p


def check_fence(fence, p, authority, now):
    need(type(fence) is CustodyFence and fence.pin_digest == authority.resource_scope_sha256
         and fence.current_active_pointer_sha256 == authority.inputs.rollback_digest
         and fence.independently_verified_isolation_sha256 == p["isolation_sha256"]
         and fence.scoped_reader_identity_sha256 == authority.independent_reader_identity_sha256
         and fence.scoped_effect_identity_sha256 == authority.independent_effect_identity_sha256
         and fence.scoped_reader_identity_sha256 != fence.scoped_effect_identity_sha256
         and is_match(DIGEST,fence.exclusive_owner_lock_sha256) and fence.exclusive_owner_lock_sha256 != "0"*64
         and fence.declaration_current is True and type(fence.observed_at_ms) is int
         and type(fence.expires_at_ms) is int and type(now) is int
         and 0 < fence.observed_at_ms <= now < fence.expires_at_ms <=
             min(fence.observed_at_ms+MAX_FENCE_MS,authority.valid_until_ms),
         "PRIVATE_STAGE_CLOUDFLARE_CUSTODY_UNVERIFIED")
    vs = fence.private_versions
    need(type(vs) is tuple, "PRIVATE_STAGE_CLOUDFLARE_VERSION_PROVENANCE_UNBOUND")
    if fence.candidate_sha256 is None:
        need(not vs,"PRIVATE_STAGE_CLOUDFLARE_VERSION_PROVENANCE_UNBOUND")
    else:
        need(is_match(DIGEST,fence.candidate_sha256) and len(vs) == len(ROLES)
             and all(type(v) is RetainedVersion and is_match(UUID,v.version_id)
                     and is_match(r"[a-zA-Z0-9._:-]{1,128}",v.provider_etag) for v in vs)
             and tuple(v.role for v in vs) == ROLES
             and len({v.version_id for v in vs}) == len(ROLES)
             and not {v.version_id for v in vs} & {x["version_id"] for x in p["scripts"].values()},
             "PRIVATE_STAGE_CLOUDFLARE_VERSION_PROVENANCE_UNBOUND")


def observe_private_scope(raw_pins, *, authority, token, capture_custody, now_ms, connection=HTTPSConnection):
    """Supply only as the independently authorized stage reader, never a writer.

    The verifier must attest current serving deployment and exact complete
    route/custom-domain/egress closure independently from these narrow GETs.
    It must also bind the supplied protected credential to the verified read
    principal and prove an exclusive resource-custody fence. No verifier means
    no Cloudflare access; if it changes during observation, no receipt.
    """
    need(type(authority) is Authority and callable(capture_custody),"PRIVATE_STAGE_CLOUDFLARE_CUSTODY_UNVERIFIED")
    p = load_pins(raw_pins,authority)
    def capture():
        try:
            return capture_custody(authority)
        except Exception:
            raise Denied("PRIVATE_STAGE_CLOUDFLARE_CUSTODY_UNVERIFIED") from None

    before = capture()
    last = now_ms()
    check_fence(before,p,authority,last)

    def current():
        nonlocal last
        witnessed = capture()
        at = now_ms()
        need(type(at) is int and at >= last and witnessed == before,"PRIVATE_STAGE_CLOUDFLARE_CUSTODY_CHANGED")
        check_fence(witnessed,p,authority,at)
        last = at

    base = "/accounts/"+p["account_id"]+"/workers/scripts/"
    declared = {role:base+w["script"] for role,w in p["scripts"].items()}
    deployments = {role:declared[role]+"/deployments/"+w["deployment_id"]
                   for role,w in p["scripts"].items() if w["deployment_id"] is not None}
    subdomains = {role:declared[role]+"/subdomain" for role in deployments}
    new_shells = {role:"/accounts/"+p["account_id"]+"/workers/workers/"+w["worker_id"]
                  for role,w in p["scripts"].items() if role not in deployments}
    versions = {v.role:declared[v.role]+"/versions/"+v.version_id for v in before.private_versions}
    get = FixedRead(token,(*deployments.values(),*subdomains.values(),*new_shells.values(),*versions.values()),
                    connection=connection)

    def verify(path,error):
        current()
        value=get.get(path,error)
        current()
        return value

    for role in ROLES:
        w = p["scripts"][role]
        if role in new_shells:
            shell = verify(new_shells[role],"PRIVATE_STAGE_CLOUDFLARE_EMPTY_WORKER_UNAVAILABLE")
            meta = shell.get("subdomain")
            need(shell.get("id") == w["worker_id"] and shell.get("name") == w["script"]
                 and "deployed_on" in shell and shell["deployed_on"] is None
                 and type(meta) is dict and meta.get("enabled") is False and meta.get("previews_enabled") is False,
                 "PRIVATE_STAGE_CLOUDFLARE_EMPTY_WORKER_MISMATCH")
            continue
        s = verify(subdomains[role],"PRIVATE_STAGE_CLOUDFLARE_PREVIEW_METADATA_UNAVAILABLE")
        need(s.get("enabled") is False and s.get("previews_enabled") is False,
             "PRIVATE_STAGE_CLOUDFLARE_PREVIEW_NOT_CLOSED")
        d = verify(deployments[role],"PRIVATE_STAGE_CLOUDFLARE_PINNED_DEPLOYMENT_UNAVAILABLE")
        rows=d.get("versions")
        need(d.get("id") == w["deployment_id"] and d.get("strategy") == "percentage"
             and type(rows) is list and len(rows) == 1 and type(rows[0]) is dict
             and rows[0].get("version_id") == w["version_id"]
             and type(rows[0].get("percentage")) in (int,float) and rows[0]["percentage"] == 100,
             "PRIVATE_STAGE_CLOUDFLARE_PINNED_DEPLOYMENT_MISMATCH")
    for v in before.private_versions:
        observed=verify(versions[v.role],"PRIVATE_STAGE_CLOUDFLARE_PINNED_VERSION_UNAVAILABLE")
        resources=observed.get("resources")
        script=resources.get("script") if type(resources) is dict else None
        need(observed.get("id") == v.version_id and type(script) is dict and script.get("etag") == v.provider_etag,
             "PRIVATE_STAGE_CLOUDFLARE_PINNED_VERSION_MISMATCH")
    current()
    version_set = digest(canonical(["DJC-WATCH-PRIVATE-VERSION-SET-V1",
       before.pin_digest,before.candidate_sha256,[[v.role,v.version_id,v.provider_etag] for v in before.private_versions]]))
    return PrivateState(authority.resource_scope_sha256,authority.inputs.rollback_digest,version_set,
                        before.candidate_sha256,version_set if before.candidate_sha256 is not None else None,
                        False,False,False)

"""One Cloudflare Create Worker POST, exclusively through protected reservation custody.

No CLI, environment lookup, token acquisition or hosted wiring. The caller must
supply an independently authenticated, durable one-use writer claim.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import http.client
import json
import re
import ssl
from typing import Protocol

from reserve_private_worker_names import (
    ACCOUNT_PATH, Custodian, EFFECT_SCOPE, HEX, NAMES, PROVIDER_WRITE, READ, REF_FIELDS,
    Refused, WORKER_ID, body, canonical, digest, match, need, plan_digest,
)

HOST = "api.cloudflare.com"
TIMEOUT_SECONDS = 5
MAX_BODY = 64 * 1024
TOKEN = re.compile(r"[A-Za-z0-9._~-]{16,512}")


@dataclass(frozen=True)
class WriteGrant:
    # Private in-memory only, never serialize; authority comes from claim adapter.
    account_id: str = field(repr=False)
    bearer: str = field(repr=False)
    operation_id: str
    worker_name: str
    plan_sha256: str
    approval_sha256: str
    writer_principal_sha256: str
    expires_at_ms: int


class Claim(Protocol):
    def __call__(self, *, operation_id: str, custodian: Custodian,
                 worker_name: str) -> WriteGrant | None:
        """Atomically consume the POST claim under the durable attempt lock.

        Independently enforce live approval, exclusive account/name writer
        custody and exact journal awaiting POST. Return no token on a replay,
        unknown status, missing route proof, expiry or unverifiable scope.
        """


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "RESERVATION_CREATE_RESPONSE_UNBOUND")
        result[key] = value
    return result


def _bad_constant(_):
    raise Refused("RESERVATION_CREATE_RESPONSE_UNBOUND")


def _created_worker(raw, name):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_BODY, "RESERVATION_CREATE_RESPONSE_UNBOUND")
    envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_bad_constant)
    need(type(envelope) is dict and envelope.get("success") is True
         and envelope.get("errors") == [] and type(envelope.get("messages")) is list
         and type(envelope.get("result")) is dict, "RESERVATION_CREATE_RESPONSE_UNBOUND")
    item = envelope["result"]
    subdomain, references, obs = (item.get(k) for k in ("subdomain", "references", "observability"))
    need(item.get("name") == name and match(WORKER_ID, item.get("id"))
         and item.get("deployed_on") is None
         and item.get("logpush") is False
         and type(obs) is dict and obs.get("enabled") is False
         and item.get("tags") == [] and item.get("tail_consumers") == []
         and type(subdomain) is dict and subdomain.get("enabled") is False
         and subdomain.get("previews_enabled") is False
         and type(references) is dict and set(references) == set(REF_FIELDS)
         and all(value == [] for value in references.values()),
         "RESERVATION_CREATE_RESPONSE_UNBOUND")
    # This is not a reservation receipt. The transaction independently reads by
    # name and immutable ID, demands explicit deployed_on:null and route closure.
    return item["id"]


class CloudflareEmptyWorkerWriter:
    def __init__(self, *, claim: Claim, now_ms, connect=http.client.HTTPSConnection):
        self._claim = claim
        self._now = now_ms
        self._connect = connect

    def create_metadata_once(self, *, operation_id, custodian, payload, verify_current):
        need(type(custodian) is Custodian and custodian.plan_sha256 == plan_digest()
             and match(HEX, custodian.account_sha256) and match(HEX, custodian.approval_sha256)
             and match(HEX, custodian.reader_principal_sha256) and match(HEX, custodian.writer_principal_sha256)
             and custodian.reader_principal_sha256 != custodian.writer_principal_sha256
             and custodian.because_exact_account_current is True
             and custodian.reader_permissions == READ
             and custodian.writer_provider_permissions == PROVIDER_WRITE
             and custodian.writer_allowed_scope == EFFECT_SCOPE,
             "RESERVATION_CREATE_CUSTODY_UNBOUND")
        expected_operation = digest(["DJC-WATCH-EMPTY-WORKERS-RESERVATION-V1",
                                     custodian.account_sha256, custodian.plan_sha256])
        name = payload.get("name") if type(payload) is dict else None
        need(type(name) is str and name in NAMES and operation_id == expected_operation,
             "RESERVATION_CREATE_SCOPE_UNBOUND")
        request = canonical(body(name))
        try:
            need(canonical(payload) == request, "RESERVATION_CREATE_SCOPE_UNBOUND")
            verify_current()
            grant = self._claim(operation_id=operation_id, custodian=custodian, worker_name=name)
            need(type(grant) is WriteGrant
                 and match(WORKER_ID, grant.account_id)
                 and digest(["DJC-WATCH-RESERVATION-ACCOUNT-V1", grant.account_id]) == custodian.account_sha256
                 and type(grant.bearer) is str and TOKEN.fullmatch(grant.bearer) is not None
                 and (grant.operation_id, grant.worker_name, grant.plan_sha256, grant.approval_sha256,
                      grant.writer_principal_sha256) == (operation_id, name, custodian.plan_sha256,
                      custodian.approval_sha256, custodian.writer_principal_sha256)
                 and type(grant.expires_at_ms) is int and grant.expires_at_ms <= custodian.expires_at_ms,
                 "RESERVATION_CREATE_CUSTODY_UNBOUND")
            def current_grant():
                verify_current()
                now = self._now()
                need(type(now) is int and 0 < now < grant.expires_at_ms, "RESERVATION_CREATE_LEASE_EXPIRED")

            current_grant()
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = self._connect(HOST, 443, timeout=TIMEOUT_SECONDS, context=context)
            try:
                # Finish the TLS handshake before the final clock/revocation
                # fence. One direct request; no proxy, redirect or retry.
                connection.connect()
                current_grant()
                path = ACCOUNT_PATH.format(approved_account_id=grant.account_id)
                connection.request("POST", path, body=request, headers={
                    "Authorization": "Bearer " + grant.bearer, "Accept": "application/json",
                    "Content-Type": "application/json", "Accept-Encoding": "identity", "Connection": "close",
                })
                response = connection.getresponse()
                need(response.status == 200 and response.headers.get_content_type() == "application/json",
                     "RESERVATION_CREATE_UNCERTAIN")
                raw = response.read(MAX_BODY + 1)
            finally:
                connection.close()
            current_grant()
            return _created_worker(raw, name)
        except Exception:
            # Do not log, preserve exception chain, repeat, or continue. Even a
            # 409 or lost connection cannot prove the one-use claim did not land.
            raise Refused("RESERVATION_CREATE_STOP_STATUS_ONLY") from None

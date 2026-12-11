"""Private read-only observation for an independent Watch edge lease issuer.

This module does not sign, publish, mount, or activate a lease. Its read
credential must be provisioned apart from the broker's service secret and
have only the Access read permissions for this inspection.
"""
from datetime import datetime, timezone
from http.client import HTTPSConnection
from time import time_ns

from consume_watch_machine_production import DIGEST, Denied, canonical, decode, digest, fields, is_match, need
from read_watch_cloudflare_metadata import ACCOUNT, UUID, FixedRead, exact_access

EDGE = "watch-machine-edge.djconnect.dev/v1/watch/moments/machine"
ISSUER = r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com"
CLIENT = r"[a-f0-9]{32}\.access"
LEASE_MS = 15_000


def _time(value):
    need(type(value) is str and 0 < len(value) <= 35, "CF_EDGE_PRINCIPAL_TIMESTAMP")
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        need(date.utcoffset() == timezone.utc.utcoffset(date), "CF_EDGE_PRINCIPAL_TIMESTAMP")
        return int(date.timestamp() * 1000)
    except (ValueError, OverflowError, OSError):
        raise Denied("CF_EDGE_PRINCIPAL_TIMESTAMP") from None


def _pins(raw, approved):
    need(type(raw) is bytes and 0 < len(raw) <= 4096 and is_match(DIGEST, approved)
         and approved != "0"*64 and digest(raw) == approved, "CF_EDGE_PRINCIPAL_NOT_APPROVED")
    p = decode(raw)
    fields(p, "kind account_id application policy_id service_token_id client_id issuer release_sha256",
           "CF_EDGE_PRINCIPAL_FIELDS")
    a = p["application"]
    fields(a, "id domain audience", "CF_EDGE_PRINCIPAL_APP")
    need(p["kind"] == "watch_edge_principal_pins_v1" and a["domain"] == EDGE
         and is_match(DIGEST, a["audience"]) and a["audience"] != "0"*64
         and is_match(ACCOUNT, p["account_id"])
         and all(is_match(UUID, ident) for ident in (a["id"], p["policy_id"], p["service_token_id"]))
         and is_match(CLIENT, p["client_id"]) and is_match(ISSUER, p["issuer"])
         and is_match(DIGEST, p["release_sha256"]) and p["release_sha256"] != "0"*64,
         "CF_EDGE_PRINCIPAL_NOT_APPROVED")
    return p


def observe(raw_pins, *, approved_pins_sha256, access_read_token, connection=HTTPSConnection,
            clock=lambda: time_ns()//1_000_000):
    """Return bounded immutable input values, never credentials or authorization."""
    p = _pins(raw_pins, approved_pins_sha256)
    root = "/accounts/" + p["account_id"] + "/access"
    a = root + "/apps/" + p["application"]["id"]
    policy_path = a + "/policies/" + p["policy_id"]
    token_path = root + "/service_tokens/" + p["service_token_id"]
    read = FixedRead(access_read_token, (a, policy_path, token_path), connection=connection)
    started = clock()
    need(type(started) is int and started > 0, "CF_EDGE_PRINCIPAL_CLOCK")

    def selection():
        app = read.get(a, "CF_EDGE_PRINCIPAL_APPLICATION_UNAVAILABLE")
        policy = read.get(policy_path, "CF_EDGE_PRINCIPAL_POLICY_UNAVAILABLE")
        exact_access(app, policy, p)
        token = read.get(token_path, "CF_EDGE_PRINCIPAL_TOKEN_UNAVAILABLE")
        need(token.get("id") == p["service_token_id"] and token.get("client_id") == p["client_id"]
             and token.get("enabled") is True
             and not token.get("leak_reported_at") and "client_secret" not in token,
             "CF_EDGE_PRINCIPAL_WRONG_SERVICE_IDENTITY")
        expiry = _time(token.get("expires_at"))
        updated = _time(token.get("updated_at"))
        need(0 < updated <= started < expiry, "CF_EDGE_PRINCIPAL_SERVICE_WINDOW")
        return updated, expiry

    first = selection()
    need(first == selection(), "CF_EDGE_PRINCIPAL_SELECTION_CHANGED")
    until = min(started + LEASE_MS, first[1])
    finished = clock()
    need(type(finished) is int and started <= finished < until, "CF_EDGE_PRINCIPAL_OBSERVATION_EXPIRED")
    return {"endpoint":"https://"+EDGE,"issuer":p["issuer"],"audience":p["application"]["audience"],
            "bridgeServiceIdentity":p["client_id"],"observedAtMs":started,"expiresAtMs":until,
            "generation":digest(canonical(["DJC-WATCH-EDGE-OBSERVED-PRINCIPAL-V1",approved_pins_sha256,*first]))}

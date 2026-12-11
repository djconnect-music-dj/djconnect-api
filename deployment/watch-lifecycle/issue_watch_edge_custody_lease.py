"""Issue a short private lease from exact current Access evidence.

The caller supplies separately reviewed signer custody and current approval.
There is no CLI, public intake, signer provisioning, persistence, or deploy.
"""
from base64 import urlsafe_b64decode, urlsafe_b64encode
from http.client import HTTPException, HTTPSConnection
from time import time_ns

from consume_watch_machine_production import Denied, canonical, decode, digest, fields, is_match, need
from read_watch_edge_principal import ISSUER, observe

CERT_PATH = "/cdn-cgi/access/certs"
MAX_CERTS = 32_768
PREFIX = b"DJC-WATCH-EDGE-CUSTODY-LEASE-V1\n"


def _enc(raw):
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _int(raw):
    need(is_match(r"[A-Za-z0-9_-]{1,684}", raw), "CF_EDGE_LEASE_INVALID_RSA_KEY")
    data = urlsafe_b64decode(raw + "="*((-len(raw))%4))
    need(data and data[0] != 0 and _enc(data) == raw, "CF_EDGE_LEASE_INVALID_RSA_KEY")
    return int.from_bytes(data, "big")


def _keys(issuer, connection):
    need(is_match(ISSUER, issuer), "CF_EDGE_LEASE_ISSUER")
    conn = connection(issuer.removeprefix("https://"), timeout=4)
    try:
        # Public GET for a pinned team's signing keys. No Authorization and
        # never a token-derived key URL, CDN Location or redirected body.
        conn.request("GET", CERT_PATH, headers={"Accept":"application/json","Accept-Encoding":"identity",
                                                "Cache-Control":"no-store"})
        r = conn.getresponse()
        need(r.status == 200 and r.getheader("Content-Encoding","identity") == "identity"
             and r.getheader("Content-Type","").split(";")[0] == "application/json",
             "CF_EDGE_LEASE_PUBLIC_KEYS_UNAVAILABLE")
        raw = r.read(MAX_CERTS+1)
        need(0 < len(raw) <= MAX_CERTS, "CF_EDGE_LEASE_PUBLIC_KEYS_UNAVAILABLE")
        keys = decode(raw).get("keys")
        need(type(keys) is list and 1 <= len(keys) <= 8, "CF_EDGE_LEASE_PUBLIC_KEYS_UNAVAILABLE")
        for key in keys:
            fields(key,"alg e kid kty n use","CF_EDGE_LEASE_INVALID_RSA_KEY")
            need(key["alg"] == "RS256" and key["kty"] == "RSA" and key["use"] == "sig"
                 and is_match(r"[A-Za-z0-9_-]{1,128}",key["kid"])
                 and 2048 <= _int(key["n"]).bit_length() <= 4096 and _int(key["n"]) % 2 == 1
                 and key["e"] == "AQAB","CF_EDGE_LEASE_INVALID_RSA_KEY")
        need(len({key["kid"] for key in keys}) == len(keys), "CF_EDGE_LEASE_DUPLICATE_KEY")
        return sorted(keys, key=lambda x:x["kid"])
    except (HTTPException,OSError,ValueError,TypeError,AttributeError):
        raise Denied("CF_EDGE_LEASE_PUBLIC_KEYS_UNAVAILABLE") from None
    finally:
        conn.close()


def issue(raw_pins, *, approved_pins_sha256, access_read_token, is_approved_current, sign,
          api_connection=HTTPSConnection, key_connection=HTTPSConnection,
          clock=lambda:time_ns()//1_000_000):
    def authorized():
        need(is_approved_current(approved_pins_sha256) is True,"CF_EDGE_LEASE_APPROVAL_NOT_CURRENT")

    def selection():
        return observe(raw_pins,approved_pins_sha256=approved_pins_sha256,access_read_token=access_read_token,
                       connection=api_connection,clock=clock)

    def pin(value):
        return {k:v for k,v in value.items() if k not in ("observedAtMs","expiresAtMs")}

    authorized()
    permit=selection()
    keys=_keys(permit["issuer"],key_connection)
    again=selection()
    need(pin(again) == pin(permit),"CF_EDGE_LEASE_PRINCIPAL_CHANGED")
    generation = digest(canonical(["DJC-WATCH-EDGE-CUSTODY-GENERATION-V1",permit["generation"],keys]))
    permit = permit | {"generation": generation, "expiresAtMs": min(permit["expiresAtMs"],again["expiresAtMs"])}
    def fresh():
        now=clock()
        need(type(now) is int and permit["observedAtMs"] <= now < permit["expiresAtMs"],
             "CF_EDGE_LEASE_EXPIRED")
    authorized()
    fresh()
    data=canonical({"kind":"watch_machine_edge_custody_lease_v1","permit":permit,"keys":keys})
    signature=sign(PREFIX+data)
    need(type(signature) is bytes and len(signature) == 64 and any(signature),"CF_EDGE_LEASE_SIGNER_UNAVAILABLE")
    authorized()
    fresh()
    return {"payload":_enc(data),"signature":_enc(signature)}

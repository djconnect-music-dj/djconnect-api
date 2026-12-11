"""Corroborate the exact private Worker version bytes with a separate reader.

This module has no CLI, discovers no identities, and does not read active/public
script content. A protected caller must attest the pins and credential before
every GET, and maintain custody across the read. No release or effect port.
"""
from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from dataclasses import dataclass
from http.client import HTTPSConnection, HTTPException

from consume_watch_machine_production import Denied, DIGEST, decode, digest, is_match, need
from read_watch_cloudflare_metadata import ACCOUNT, HOST, PREFIX, UUID

PRIVATE_MODULES = {"watch_authority": "watch-machine-authority.mjs", "watch_broker": "watch-machine-broker.mjs"}
MAX_BODY = 4 * 1024 * 1024
MAX_MODULE = 2 * 1024 * 1024


@dataclass(frozen=True)
class Pin:
    role: str
    worker_id: str
    version_id: str
    module_sha256: str


@dataclass(frozen=True)
class Proof:
    role: str
    version_id: str
    module_sha256: str


def _check(account, rows):
    need(is_match(ACCOUNT, account) and account != "0"*32 and type(rows) is tuple
         and len(rows) == len(PRIVATE_MODULES)
         and all(type(row) is Pin and is_match(ACCOUNT, row.worker_id)
                 and row.worker_id != "0"*32 and is_match(UUID, row.version_id)
                 and is_match(DIGEST, row.module_sha256) and row.module_sha256 != "0"*64 for row in rows)
         and tuple(row.role for row in rows) == tuple(PRIVATE_MODULES)
         and len({row.worker_id for row in rows}) == len(rows)
         and len({row.version_id for row in rows}) == len(rows), "CF_PRIVATE_CONTENT_PINS_INVALID")


def _module(response, row):
    missing = "CF_PRIVATE_CONTENT_EXACT_MODULE_UNAVAILABLE"
    need(type(response) is dict and response.get("id") == row.version_id
         and response.get("urls") == [] and response.get("main_module") == PRIVATE_MODULES[row.role]
         and response.get("main_script_base64") in (None, "")
         and not response.get("assets"), missing)
    modules = response.get("modules")
    need(type(modules) is list and len(modules) == 1 and type(modules[0]) is dict, missing)
    part = modules[0]
    encoded = part.get("content_base64")
    need(part.get("name") == PRIVATE_MODULES[row.role]
         and part.get("content_type") == "application/javascript+module"
         and type(encoded) is str and 0 < len(encoded) <= (MAX_MODULE+2)//3*4, missing)
    try:
        body = b64decode(encoded, validate=True)
    except (ValueError, Base64Error):
        raise Denied(missing) from None
    need(0 < len(body) <= MAX_MODULE and b64encode(body).decode("ascii") == encoded
         and digest(body) == row.module_sha256, "CF_PRIVATE_CONTENT_DIGEST_MISMATCH")
    return Proof(row.role, row.version_id, row.module_sha256)


def read_exact_versions(account, rows, *, token, assert_custody, connection=HTTPSConnection):
    """Fixed HTTPS GETs only; return redacted receipts, never raw version bodies."""
    _check(account, rows)
    need(is_match(r"[A-Za-z0-9._~-]{16,256}", token) and callable(assert_custody),
         "CF_PRIVATE_CONTENT_READER_UNAVAILABLE")

    def current():
        try:
            witnessed = assert_custody(account, rows, token)
        except Exception:
            raise Denied("CF_PRIVATE_CONTENT_CUSTODY_UNVERIFIED") from None
        need(witnessed is True, "CF_PRIVATE_CONTENT_CUSTODY_UNVERIFIED")

    def get(row):
        current()
        path = (f"{PREFIX}/accounts/{account}/workers/workers/{row.worker_id}"
                f"/versions/{row.version_id}?include=modules")
        failure = "CF_PRIVATE_CONTENT_READ_FAILED"
        conn = connection(HOST, timeout=12)
        try:
            conn.request("GET", path, headers={"Authorization": "Bearer " + token,
                "Accept": "application/json", "Accept-Encoding": "identity", "Cache-Control": "no-store"})
            result = conn.getresponse()
            need(result.status == 200 and result.getheader("Location", None) is None
                 and result.getheader("Content-Encoding", "identity") == "identity"
                 and result.getheader("Content-Type", "").split(";")[0] == "application/json", failure)
            raw = result.read(MAX_BODY+1)
            need(0 < len(raw) <= MAX_BODY, failure)
            payload = decode(raw)
            need(type(payload) is dict and payload.get("success") is True
                 and payload.get("errors") == [], failure)
            proof = _module(payload.get("result"), row)
        except (OSError, ValueError, HTTPException):
            raise Denied(failure) from None
        finally:
            conn.close()
        current()
        return proof

    return tuple(get(row) for row in rows)

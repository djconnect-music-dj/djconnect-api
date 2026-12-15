"""Use body-bound GitHub workflow identity for the exact Relay catalog writer."""

import re
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from project_release_catalog_writer import _WRITE
from verified_iphone_release import ReleaseRejected, canonical, decode, fits, require, sha256

_ENDPOINT = "https://api.djconnect.dev/v1/internal/apple-project-release-catalog"
_AUDIENCE = "urn:djconnect:project-release-catalog:v1:"
_USER_AGENT = "DJConnect-Project-Release-Catalog/1.0"

TRANSPORT_REJECTION_CATEGORIES = frozenset({
    "project_catalog_issuer_unavailable", "project_catalog_issuer_rejected",
    "project_catalog_workflow_token_unavailable", "project_catalog_transport_redirect",
    "project_catalog_relay_forbidden", "project_catalog_relay_rejected",
})


class _DenyRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        raise ReleaseRejected("project_catalog_transport_redirect")


def _issuer_url(url, audience):
    require(type(url) is str and len(url) <= 8192, "project_catalog_issuer_unavailable")
    parsed = urlsplit(url)
    require(parsed.scheme == "https"
            and fits(parsed.hostname, r"[a-z0-9][a-z0-9-]{0,62}\.actions\.githubusercontent\.com")
            and parsed.netloc == parsed.hostname and not parsed.fragment,
            "project_catalog_issuer_unavailable")
    fields = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=16)
    require(all(key != "audience" for key, _ in fields), "project_catalog_issuer_unavailable")
    return urlunsplit(parsed._replace(query=urlencode([*fields, ("audience", audience)])))


def _get_json(opener, request, limit, destination):
    try:
        with opener.open(request, timeout=12) as result:
            require(result.status == 200 and result.url == request.full_url, "project_catalog_transport_rejected")
            return decode(result.read(limit))
    except HTTPError as error:
        with error:
            category = f"project_catalog_{destination}_rejected"
            if destination == "relay" and error.code == 403:
                category = "project_catalog_relay_forbidden"
        raise ReleaseRejected(category) from None
    except (URLError, OSError):
        raise ReleaseRejected(f"project_catalog_{destination}_rejected") from None


def catalog_writer_port(issuer_url, request_token):
    # The request credential is kept in this process only. Neither credential
    # nor minted token is passed to the subprocess used for Apple metadata reads.
    require(fits(request_token, r"[A-Za-z0-9_.-]{20,8192}"), "project_catalog_issuer_unavailable")
    opener = build_opener(_DenyRedirect())
    opener.addheaders = [("User-Agent", _USER_AGENT)]

    def query(statement, params):
        from ingest_project_release import _READBACK

        if statement == _WRITE:
            batch, authority, count = params
            original = decode(b'{"rows":' + batch.encode("ascii") + b'}')["rows"]
            require(len(original) == count and 1 <= count <= 5, "invalid_project_catalog_batch")
            rows = [{key: row[key] for key in ("descriptor", "provenance_digest")} for row in original]
            command = {"operation": "commit", "authority": authority, "rows": rows}
        else:
            require(statement == _READBACK, "project_catalog_unexpected_statement")
            authority, encoded_digests = params
            digests = decode(b'{"digests":' + encoded_digests.encode("ascii") + b'}')["digests"]
            command = {"operation": "readback", "authority": authority, "digests": digests}
        payload = canonical(command)
        audience = _AUDIENCE + sha256(payload)
        # Rebuild a fresh assertion for each exact canonical command.
        try:
            url = _issuer_url(issuer_url, audience)
        except ValueError:
            raise ReleaseRejected("project_catalog_issuer_unavailable") from None
        identity = _get_json(opener, Request(url, headers={"Authorization": "Bearer " + request_token,
                                                          "Accept": "application/json"}), 32768, "issuer")
        token = identity.get("value")
        require(fits(token, r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
                and len(token) <= 8192, "project_catalog_workflow_token_unavailable")
        result = _get_json(opener, Request(_ENDPOINT, method="POST", data=payload,
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                     "Accept": "application/json"}), 16384, "relay")
        require(set(result) == {"results"} and isinstance(result["results"], list),
                "project_catalog_transport_rejected")
        return result["results"]

    return query

# Cloudflare empty Worker metadata writer (not mounted)

This source implements only the official Cloudflare Create Worker metadata
POST. The protected workflow remains incapable of executing it. No shell
command, automatic credential lookup, provider retry, code/version upload,
deployment, route, access policy, storage, or secret operation was added.

Connect the writer only as the existing transaction's
`ProtectedPorts.create_metadata_once` implementation, using a distinct
`Claim` adapter in the protected job. That adapter must independently verify
current exact owner approval, selected Cloudflare account, the read principal
and authoritative absence/route closure, and the isolated writer principal's
account-scoped Workers Scripts Write. It must atomically consume a separate
one-use POST claim beneath the existing durable attempt lock, mint/release the
short-lived in-memory grant only there, and refuse a retry after an unknown
outcome. Do not retain or print the account coordinates, bearer or provider
response. The protected reader independently corroborates exact name and
immutable ID, explicit absence of deployment and all exposure before receipts
are confirmed. A Cloudflare POST response is neither a closure receipt nor
proof of authenticated account scope.

No such hosted claim/journal/route authority or scoped writer is known to be
available. Before binding: review and protect the exact committed workflow
and issuer, verify independent closure and exclusive custody, and authorize
only then a short-lived single-account Workers Scripts Write credential, not
Workers Admin. Cloudflare cannot enforce the three-name restriction in that
provider permission: require the trusted isolated writer to enforce it.
Do not ask for a token until this custody is ready. Stop if provider behavior
differs from the strictly accepted metadata contract; never fall back to
code upload or a browser shortcut.

Contract: <https://developers.cloudflare.com/api/workers/methods/create/>.
Offline test: from `deployment/watch-lifecycle`,
`python3 -m unittest -q test_cloudflare_empty_worker_writer`.

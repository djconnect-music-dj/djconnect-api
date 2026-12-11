# Private Watch version content readback

The closed-stage metadata reader verifies version IDs, route isolation and
provider metadata under an independent control-plane witness. Those checks do
not prove downloaded source bytes match the approved bundle.

`read_private_stage_content.py` adds a separate byte check. The protected caller
must supply the two individually pinned Worker and version IDs, pinned module
hashes, a read-only credential held separately from the writer, and current
independent custody checks. It calls only the
[version-specific Cloudflare endpoint with `include=modules`](https://developers.cloudflare.com/api/workers/versions/methods/get/).
It refuses a version URL, redirect, missing or additional module, or altered
content. It never writes a provider resource, returns raw modules, logs
credentials, or gets current source by Worker name.

The supported credential is a dedicated account-owned token with Individual
Workers Content Read-Only for the already-reserved authority and broker.
Do not substitute a product-wide token, the route's Access token, or credentials
from HA-dev. Its secret slot is separate from the broader metadata reader; the
byte reader does not claim that all independent metadata is satisfiable with
only these two Worker permissions.

This new function is unwired. A hosted protected run, actual scoped
readback, approval and custody integration are still required. It does not
activate or upload versions, install a route, or grant authorization.

From this directory: `python3 -m unittest -v test_read_private_stage_content
test_read_private_stage_custody test_private_stage_journal`.

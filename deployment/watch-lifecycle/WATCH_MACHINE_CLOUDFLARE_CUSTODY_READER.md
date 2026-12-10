# Cloudflare custody reader for protected private version staging

Exact source target: integrated Relay review tree
`f300cb195051a8d17fe184baeae4c7e1b65d4581`. This module is not wired into
the production workflow and does not have any Cloudflare mutation port.

`read_private_stage_custody.py` can corroborate an *already authenticated*
protected control-plane observation via exact HTTPS GETs. Without the
independently held protected custody reader, the first provider call is
denied. The pin document is hashed against the resource scope of the exact
stage authority and includes the provider account, one immutable Worker ID
per already approved private runtime role, and either an exact retained
deployment plus version or an explicit known never-deployed shell. The exact
canonical rollback-pointer digest and independently authorized no-route
observation are bound to that plan.

- For an existing pinned deployment, independently corroborate its exact
  version and 100% allocation using [GET deployment by ID](https://developers.cloudflare.com/api/workers/deployments/methods/get/),
  plus [GET script subdomain](https://developers.cloudflare.com/api/workers/subdomains/methods/get/)
  requiring both workers.dev and previews disabled. A historical deployment
  read does **not** by itself prove it is currently serving.
- For an already created, separately approved empty Worker identity, use
  [GET exact Worker](https://developers.cloudflare.com/api/workers/methods/get/)
  by immutable ID and require the name, explicit `deployed_on:null`, and
  both subdomain/preview flags false. This does not create that identity.
- If an exact private candidate is already retained, independently compare
  each [exact immutable version metadata](https://developers.cloudflare.com/api/workers/legacy/scripts/versions/methods/get/)
  against independently verified provenance and its retained provider
  metadata ETag. An ETag is not a trusted digest of signed build contents.
- Do not use any list endpoint, guessed fallback host, redirects, provider
  credential endpoints, data queries, application test egress, or a token
  or raw metadata artifact. All protected gates must remain current before
  and after each GET.

These GETs cannot prove absence of all custom domains, zone routes or external
provider bindings; the protected custody port must prove those independently
as well as the actual live active-pointer selection, project-scope identity
and segregated read/effect principals, and hold exclusive custody across the
operation. A review-only synthetic port cannot supply that positive
observation. Cloudflare’s [version API](https://developers.cloudflare.com/api/workers/legacy/scripts/versions/methods/create/)
separates upload from deployment, but does not document a multi-Worker
conditional upload/atomic CAS protocol. A live provider effect adapter must
therefore separately qualify exclusive custodial ownership and the durable
one-attempt journal. This change does not add an upload or deploy function.

Earliest provider mutation that could be approved separately from a combined
live deployment: reserve explicitly named **new empty Worker identities** via
[Create Worker](https://developers.cloudflare.com/api/workers/methods/create/)
with both subdomain and previews explicitly false, no code, routes, triggers,
domains, secrets, or service bindings; read back the unchanged closed state
and immutable IDs. An existing public Relay Worker is not one of these
private placeholders. Do not initialize a replacement D1 or modify its
ledger for the placeholders. SQLite namespaces need their independently
reviewed owning Worker export/migration lifecycle; do not make manual
backfills or activate owner rows to make inventory pass. Extant Access
application metadata alone is not Service Auth, a broker, or route/credential
custody, and this module does not mutate Access or tokens.

```sh
cd deployment/watch-lifecycle
python3 -m unittest -v test_read_private_stage_custody test_stage_watch_machine_private \
  test_watch_cloudflare_metadata test_consume_watch_machine_production
```

# Private, deny-only initial deployment: review only

The callable follows the pinned official deny-only source selector and exact
first-deploy intent. This is a **real production control-plane mutation if
ever authorized**: it creates the first active pointer inside the reserved
private authority Worker and the broker Worker, and one new SQLite namespace
for each. It is not registration metadata, a version-only stage, combined
Relay release, or activation of public routes or push.

The sole endpoint is Cloudflare's documented
[Create Worker Version](https://developers.cloudflare.com/api/workers/versions/methods/create/),
POST by immutable Worker ID with explicit `deploy=true`, exact official module
as JSON/base64, and just the per-Worker new SQLite class/tag in migrations.
No D1, service, secret or actor bindings; no edge change, public host, preview,
schedules, traffic on the existing Relay, or provider egress. Route and
exclusive write-control closure are required before and during the effect;
an actual qualified no-egress test proof must be authenticated outside
this module. TLS uses the fixed provider origin; no retry or redirects.
The runner advances only after independent exact version/deployment+module
digest+namespace/class verification and durable confirmation. Any ambiguous
or previously burned attempt requires status-only reconciliation and
separate protected approval, not automatic resume or cleanup.

No hosted wiring, caller-supplied approval, credentials, or trusted production
ports exist here. An approved independently authenticated Core manifest
must bind the deterministic intent, operators and no-egress proof, and a
separate protected independent provider reader, one-use external journal,
exclusive control-plane fence and scoped writer claim must prove current state
and grant least privilege. In particular there is no provider guarantee here
for an atomic, cross-Worker first-deploy or a concurrent external-writer CAS;
the custody implementation must supply exclusive control and preserve the
partial result if the second mutation cannot be safely performed. Do not treat
provider acceptance as namespace/traffic proof. No Apple client build needed.

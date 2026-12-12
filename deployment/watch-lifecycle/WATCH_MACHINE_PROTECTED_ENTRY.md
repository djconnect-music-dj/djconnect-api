# Protected production workflow entry

This source-only consumer borrows the immutable workflow/manifest pattern from
`.github/workflows/deploy-api-worker.yml` and private artifact handling from
`deployment/host-wake/consume_private_worker.py`. It grants no provider
permissions and includes no provisioning adapter.

`.github/workflows/watch-machine-production.yml` uses protected main and the
existing owner-reviewed `watch-machine-production` environment. Each
manual phase runs the exact checked workflow revision with Actions and Contents
read only. The inventory phase can make a genuine GitHub-side bound receipt,
and only for a currently protected Core operational manifest, currently
protected Relay main and exact successful builder / Final run attempts.
The closed Core manifest contract lives prospectively at the immutable path
`docs/release/watch-machine-production/OPERATIONAL_MANIFEST.json`. Its locators
are the exact `core_manifest_sha`, SHA-256 of those manifest bytes, and exact
integrated artifact ID; the manifest binds runtimes, workflow/run attempts,
artifact digests, approval expiry, rollback and redacted custody metadata
digests. It is not created by this Relay patch.

Because neither current named workflow builds a production candidate, the
prospective builder identity is distinct:
`.github/workflows/integrated-relay-release-artifact.yml`, with exactly one
GitHub ZIP member `integrated-relay-release.tar.gz`. The admitted TAR layout
is defined in the consumer: exact bounded Relay/broker/edge/authority modules,
redacted binding configuration and canonical combined evidence with member
digests and every channel, `activation_allowed:false`. This name/layout is a
new proposed downstream contract, not a claim that the hosted builder exists.
Current normal release and separate deny-only Watch assembly can never be
accepted by renaming or re-sealing an artifact; current source prep has
different identity, evidence kind and phase.

Inventory reads no Cloudflare resources. It validates metadata and checksums
only, does not execute the downloaded archive, and returns a small inventory
artifact with provider verification/activation explicitly false. Stage and
activation are separate dispatches and require an independently read earlier
successful inventory run/attempt, immutable inventory artifact ID and ZIP
digest, exact fixed member contents, and identical new live GitHub-side
readbacks. Missing/wrong/expired inputs stop before any lower stage. Valid
evidence **still** stops at `PROTECTED_PRODUCTION_CUSTODY_ADAPTER_UNAVAILABLE`:
there is no independently approved read-only encrypted production metadata
reader, private provider installer, shared same-owner canary or activation
adapter configured in this revision. The missing adapter is not replaced
with an environment flag, self-provided receipt, HA-dev or public fallback.

No new installed Apple build is prerequisite to validating the server artifact
or protecting an empty release catalogue. Later genuine signed role admission,
real device enrolment/consent and provider delivery remain separate. Do not
take this read-only entrypoint as permission or evidence for any actual effect.

Offline tests:
```sh
cd deployment/watch-lifecycle
python3 -m unittest -v test_consume_watch_machine_production
```

## Cloudflare control-plane inventory extension

After the protected inventory job validates the GitHub provenance, its
inventory-only step may use a separately provisioned **read-only** metadata
credential over TLS. The exact byte digest of the private, closed
`watch_machine_cloudflare_inventory_pins_v1` document is the approved Core
manifest's `custody_metadata_digest`. It is supplied only by the protected
environment, not by dispatch inputs. Both sets of evidence are bound to the
same protected workflow run. The inventory output is fixed-schema diagnostics
with a parent receipt digest and plan digest and never includes raw provider
data. Missing evidence, wrong IDs, denied metadata read, or oversize/redirect
response stops the protected workflow without an authority receipt.

The adapter permits only six endpoint-specific HTTPS GETs to the fixed
Cloudflare API: [Access application](https://developers.cloudflare.com/api/zero-trust/access/applications/methods/get/),
[that application's one policy](https://developers.cloudflare.com/api/zero-trust/access/applications/policies/methods/get/),
[one exact D1 database's metadata](https://developers.cloudflare.com/api/d1/methods/get/)
and [exact named Worker version metadata](https://developers.cloudflare.com/api/workers/legacy/scripts/versions/methods/get/)
for each private role. It validates one exact path-scoped Service Auth rule,
exact version IDs and named private endpoint plus its immutable D1 and actor
bindings, using an independently reviewed resource plan. Legacy/HA-dev
aliases, widened hosts/rules, redirects, provider credentials and any
unexpected output fields are not admitted. It does not retrieve the service
token or secrets, read table data, query D1 SQL, remotely probe a Worker,
verify current routing/activation, or call APNs. A metadata token must be
separately approved for this account and least-privilege read-only permission
families: Access apps/policies read and exact resource-scoped Worker and D1
metadata reads. Provider configuration can change; consult current linked
API docs before that approval.

A redacted metadata receipt is useful but does not prove service credential
custody, pipeline authority, active route policy, migration ledger contents,
permission to stage, provider readiness, or app delivery. No effect capability
is installed in this revision; stage and activation remain closed even after
the validated readback, and all generic route guards retain current denial
until the corresponding approved effect and proof adapters exist. This source
does not provision or read any present protected credential.

Additional offline tests:
```sh
cd deployment/watch-lifecycle
python3 -m unittest -v test_watch_cloudflare_metadata test_consume_watch_machine_production
```

## Source-only private version staging transaction

`stage_watch_machine_private.py` implements the reusable private stage
boundary. It is intentionally not called by the protected workflow. It
requires a separately authenticated protected verifier, exact scoped reader,
one-use durable attempt journal, and private-version-only provider effect
adapter. Each port is absent from hosted execution. The only installed entry
point still closes with `PROTECTED_PRODUCTION_CUSTODY_ADAPTER_UNAVAILABLE`.

The transaction checks the original immutable GitHub and redacted Cloudflare
inventory bytes, already approved source/manifest and artifact digests,
accepted complete all-five artifact and exact old active rollback pointer.
A trusted port authenticates both original hosted receipts and evaluates
separate live principals: exact private metadata read, and exact private
version creation. It then independently reads the existing private scope,
rejects public route or default provider egress, durably reserves the exact
operation once, and rereads the same private scope and current authority
before handing off the immutable bytes to the private-version-only port.
The port must independently enforce the supplied compare fence and
idempotency key before any effect; it cannot change the active pointer,
create provider resources, publish public routes, contact APNs or activate the
five roles. The canonical private-Worker adapter demonstrates the pre/post
readback pattern, not permission to reuse its deploy or rollback effects.

An independently verified post-read must match the new exact version set,
without moving the currently serving pointer. Repeating an already retained
exact stage is read-only. Any ambiguous write leaves its attempt reserved,
does not retry or fall back, and can be inspected with status-only evidence.
Actual provider atomicity, control-plane credentials, existing approved
private scripts/ownership, immutable metadata and CAS custody must be
verified independently before wiring this code. If a provider cannot
perform the required guarded operation, this seam remains unavailable.

```sh
cd deployment/watch-lifecycle
python3 -m unittest -v test_stage_watch_machine_private test_watch_cloudflare_metadata test_consume_watch_machine_production
```

### Broker-only credential recipient preflight

`private_version_requests.plan_broker_custody` is an offline preflight only.
It requires the established private-stage exact package and rollback pins,
an independently reviewed Cloudflare Access Client ID digest, and a fresh
authenticated recipient witness restricted to the exact Broker worker ID
and compiled module. It produces only the redacted descriptor
`WATCH_MACHINE_BROKER_ACCESS_CLIENT_SECRET` (`secret_text`) and the exact
[Worker Version create](https://developers.cloudflare.com/api/workers/versions/methods/create/)
target with `deploy=false`. It accepts no secret text or deployment mode.
The active pointer must not move; neither the ordinary script secrets API
nor the deployment API is part of this contract. The descriptor does not
reserve an attempt, write a binding, or authorize token creation.

Hosted execution has no authenticated recipient capture or broker-only
direct secret writer. A later protected adapter must securely receive the
one-time token value directly, preserve the current active pointer and
provider preview/domain closure, and independently compare the exact
dormant Worker bytes and encrypted binding name. Neither GitHub inventory
nor matching Client ID by itself asserts that this handoff is installed.

`broker_private_custody_writer.stage_broker_secret` is the corresponding
transport-injected transaction, not a workflow or CLI. It needs a genuine
exclusive resource/currentness fence, independent immutable CAS (one attempt
per exact Worker and approved Access Client ID), a direct in-memory receiver
that cannot create or reissue credentials, and a narrow version-create port.
The version request and credential are separate: only the existing
`versions?deploy=false` POST may carry one `secret_text` binding to that
exact Broker and a non-secret version tag. The transport must forbid redirects,
retries, body logging, credential persistence and any endpoint substitution.
A time-out burns the attempt: `inspect_broker_secret` can confirm the
metadata of the same version under a current authorized read fence, but it
can never send back the value, repeat the write or create a credential.
No provider guarantee binds token creation, CAS and version creation in
one transaction. Nothing is mounted to a hosted credential or provider.

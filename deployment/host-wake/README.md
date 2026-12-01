# Protected iPhone Live Activity host preparation

This API custodian tool prepares the existing private host-wake native-policy
body. Publishing it requires the separate operator signature and submission.

The selected run must be a successful workflow dispatch from the canonical
Apple repository's main branch and its iPhone secure-distribution relay.
In a single run, the signed host and completed physical deployment artifacts
must agree on the source, release manifest and Apple input artifact.
The tool reads their provenance and archive digests using the existing trusted
GitHub session, then independently verifies each exact archive and the signed
host record digest. Receipt bytes supplied by a caller or retained after a
failed installation cannot satisfy these provenance checks. Signed Apple
development and sandbox APNs entitlements are bound separately. This route
selects the internal iPhone distribution.

The protected API operator also needs a trusted in-process read of the active
Core Live Activity original for the same device, owner, source, native key and
signed host selection. A disabled, expired or changed original cannot prepare a
policy. The caller must recheck the live original at actual protected HMAC
submission. The operator HMAC credential stays with the selected API
custodian. The adapter exposes no general RPC or file-based trust loader.

The protected first attestation still verifies the exact selected signed build
and Apple app identifier. App Attest binds the version and validation
category to the original authenticator bytes and the device key. Missing
authenticated extensions cannot be replaced by client bundle metadata. Future
Apple releases may use the same adapter with their own successful protected
run and current per-device native policy. Their build number does not change
the API source or trigger a Worker deployment.

Before live use, compose the genuine Core consent readback and the preexisting
HMAC custody in an approved protected operator process. Verify the successful
signed iPhone installation, Apple attestation, consent withdrawal, provider
acceptance and the local ActivityKit update independently.


The protected release workflow can call
`export_verified_iphone_release_assignment(run_id)` to materialize the
allowlisted metadata from both same-run artifacts. Review and apply those
bytes through protected API release assignment custody. The private
preparer appends fresh original scope and signs only after checking the
independently existing live grant. The preparer does not fetch GitHub
artifacts during the original device request. Rotating the release
assignment does not require changing product API source.

## Closed private Worker release preparation

Run `prepare_private_worker.py` from the protected release operator
workspace with `--api-source` pointing to an exact clean approved API
checkout with lockfile-installed dependencies. Supply its full
`--api-sha`, successful exact `--api-final-run`, and a fresh external
`--output` directory. The tool reads the actual Final through the official
GitHub repository and packages the separate named Worker with a local
Wrangler dry run. The public API release artifact is a different product.

Pass the actual `--iphone-run` or `--ipad-mini-run` with both protected release
artifacts and a redacted, independently verified `--custody-readback` JSON
record. Select one host for this role. For iPad mini, the protected iPad relay
must bind the same run and attempt to the exact `ipad-mini` signed app digest,
separate APS and App Attest environments, and the matching physical install.
The private operator then requires a current `ipados` consent witness and
authorization for that exact Apple installation. A successful iPhone install,
other iPad install, or signing-only receipt cannot supply that evidence. Its
fields are listed in the tool's `CUSTODY_DIGESTS`. Obtain those commitments
from the actual assigned account, existing receiving database and schema,
selected installation and operator grant, two distinct signer public keys,
managed installation policy, fixed signed callback/intent ingress, and
approved rollback record. The tool checks their shape and selected release
and schema identity. The real owning operator still validates their
provenance and currentness. The record never contains a credential or key.

The emitted `prerequisites.json` pins the exact private contents and lists
each absent confirmation. Status `READY_FOR_PROTECTED_OWNER_REVIEW` is a
preparation input, with `activation_allowed:false` always. The official
manifest must additionally protect the exact private Worker artifact and
runtime bindings, including the independent gate on the legacy direct
publication route for that selected installation.

The `Private Live Activity Worker artifact` workflow packages only the
canonical API main commit identified by a successful Final. Its source-only
archive and separate evidence include the exact SHA, Final run, artifact ID
and packed byte digest. This workflow has no deploy permissions or production
environment, and intentionally records production activation as false.

## Protected private Worker deployment

`Deploy private Live Activity Worker` accepts the exact current protected Core
main approval commit and the private archive artifact ID. The workflow loads
`docs/release/host-wake-private-worker/OPERATIONAL_MANIFEST.json` and the
`ha-dev-runtime-readback.json` and `custody-readback.json` records from that
commit. The `apple_release.target_device` field selects `iphone` or `ipad-mini`
with its distinct proof reader. The records bind the canonical API Final and
archive bytes, the exact signed-and-installed Apple host run, the current
HA-dev authority and
installation assignments, the independent operator grant and two distinct
verification keys, and the precise Cloudflare account, database, effective
configuration and retained rollback. Readback from other HA targets, offline
configuration validation, a signing-only Apple run, and expired approval do
not satisfy these checks. The public dispatch binding is disabled in this
operation. The owner-controlled runtime separately enforces current consent,
App Attest and the exact installation role for each first enrollment.

Configure the dedicated protected `host-wake-private-workers-production`
environment with required reviewers and protected-branch-only deployment.
`HOST_WAKE_RELEASE_READ_TOKEN` reads fixed GitHub source and artifact evidence.
Use separate protected Cloudflare credentials for
`HOST_WAKE_PRIVATE_CLOUDFLARE_READ_TOKEN` and
`HOST_WAKE_PRIVATE_CLOUDFLARE_API_TOKEN`. Limit the writer to Workers Scripts
Write on the chosen account. The reader needs Worker metadata and content, zone
inventory and Worker routes on the exact approved zones. Keep runtime signing
and relay secrets in their independently assigned provider custody. The
workflow checks closed entrypoints, the exact version bytes, resolved bindings
and the retained queue namespace. It uploads a version without activation and
inherits every binding explicitly from the approved rollback version. It then
switches only that named service to the independently verified version.
If the switch fails verification, it restores the checked old version only
when the exact attempted version is confirmed active. An uncertain failure has
no success receipt and requires provider state reconciliation before another
controlled dispatch.

### First installation

Cloudflare's [named Worker create API](https://developers.cloudflare.com/api/resources/workers/subresources/beta/subresources/workers/methods/create/)
can create an empty `djc-host-wake-consent-operator` with `subdomain.enabled`
and `subdomain.previews_enabled` explicitly false. The first-creation approval
must bind the account, exact name and closed initial configuration. Confirm the
name is absent before creation and read back the still-undeployed Worker,
closed subdomain and preview settings, and absence of routes and custom
domains. That separate action needs no live Core grant or Apple push access.

The independently approved closed baseline then needs a 100% rollback version
whose exposed handlers decline requests, the retained SQLite namespace, the
approved database and self-service bindings, and the previously provisioned
runtime secret bindings. Preserve its version ID, deployment ID and exact
module digest for the later protected manifest. This version workflow starts
after that baseline exists and cannot skip the rollback requirement. The
first-creation and baseline actions have separate operator approval. Neither
one configures the public API dispatcher or publishes any role or push.

`Bootstrap private Live Activity rollback` implements the intermediate step for
an already-created, empty Worker. Its protected Core approval is
`docs/release/host-wake-private-worker/BOOTSTRAP_ROLLBACK.json`. It binds the
exact API main source, raw deny-only module digest, provider account, complete
approved zone inventory and a current approval transcript. The source-defined
registry has a single SQLite queue class that rejects all work. The workflow
verifies that the Worker has no versions, deployments, public routes or external
service bindings, then uses the first Worker Script Upload to deploy the initial
SQLite migration and exact deny-only module together. Cloudflare cannot bind a
previously nonexistent Durable Object during an upload-only step. A separate
reader independently verifies the active version's exact bytes, namespace and
closed ingress immediately after the first deployment. The verify-only option
checks the same read path and cannot use the writer credential or emit a
deployment receipt.
It attaches no database, secrets, issuer or public dispatcher. If a candidate
already exists, the workflow stops for operator reconciliation.

The first deny-only deployment is infrastructure evidence. It does not satisfy
the replacement workflow's independently approved, fully bound rollback
requirement. Applying real bindings and authority is a separate protected
operation on the same closed service and retained queue namespace.

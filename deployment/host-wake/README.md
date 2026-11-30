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

Pass the actual `--iphone-run` with both protected release artifacts and a
redacted, independently verified `--custody-readback` JSON record. Its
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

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

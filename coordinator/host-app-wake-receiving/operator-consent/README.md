# Private Core consent readback

The API custodian performs two independent, authenticated reads before starting
an operator effect. Its destination comes from a protected installation
assignment. The connection is HTTPS to that exact origin and fixed Core route.
It refuses redirects and does not send an installation bearer or a provider
secret.

The API's per-installation P-256 signer and the Core P-256 witness signer
are distinct. Each host keeps its own private key and trusts the other's
independently selected public key. Both signatures use ECDSA SHA-256 with raw
64-byte IEEE P1363 signatures encoded as canonical unpadded base64url. Separate
request and response domains precede the canonical JSON bytes. A signed
request binds the selected installation, operator authorization, preparatory
handoff, role scope and signed iPhone release. Each read uses a fresh,
locally generated challenge, including after any error.

Core must hand the authenticated callback to the original parked owning task.
That task freshly checks the original registration, native signed host, consent
and deadline, then signs the reply. A cached reply, changed generation, stale
scope, wrong signer, altered receipt or expired original does not authorize an
effect. The reader keeps the earlier of the trusted policy, original handoff
and local request deadlines. This protocol carries only bounded scope and
replay metadata. The iPhone still receives rich contents directly from Core.

The private Worker exports the named `HostWakeConsentOperator` service
entrypoint with `publishNativePolicy`. Its default fetch returns 404. There is
no public route or default deployment binding. Only the API operator holding
the existing API HMAC can call the policy effect. The policy must reference
an existing exact operator authorization. Both Core reads must succeed
before the call to the existing policy store. The writer rechecks that
authorization and fences the database write at the earliest applicable
deadline.

The protected `HOST_WAKE_CONSENT_ASSIGNMENT` has schema version 1 and selects
an exact Core HTTPS `origin`, `installation_id` and `authorization_id`, the
`selected_ha_origin_sha256`, `signed_artifact_sha256` and
`signed_environment_receipt_sha256` digests, and an
`original_policy_expires_at_ms` from the independent assignment. It also
binds `operator_private_pkcs8_b64`, `operator_public_spki_b64` and
`core_public_spki_b64` as canonical standard Base64 of DER. Core's private
witness key stays in Core custody. The API HMAC and this new signing key stay
in API custody. Neither secret authenticates as an iPhone or substitutes for
App Attest. There is no assignment or migration created by this source.

A production caller still needs a protected service binding to this named
entrypoint, the approved installed iPhone release evidence, and a live Core
handoff parked by the same paired request that owns its original consent.
Normal pairing does not select or arm a protected operator assignment.

The assignment pins `origin_binding_sha256` to SHA-256 of canonical JSON for
the ordered array `["DJC-HOST-WAKE-CONSENT-CALLBACK-ORIGIN-V1", origin,
selected_ha_origin_sha256, installation_id, authorization_id,
signed_artifact_sha256, signed_environment_receipt_sha256]`. Deployment
reviews this commitment separately with the actual fixed Core HTTPS origin.
The historical selected HA digest is opaque and still matches the live policy.
Changing either value without the approved commitment refuses egress.

For a handoff-managed installation, configure the same exact installation
in the protected receiving runtime's
`HOST_WAKE_CONSENT_MANAGED_INSTALLATIONS` JSON string array before enabling
the dedicated operator. Its legacy direct native-policy write is refused.
Other approved legacy installations retain their existing handling.
Withdrawal remains on the existing routes for both.

The named `receiveConsentIntent` entry accepts a signed Core signal only
through a separately protected service binding. Set
`HOST_WAKE_CONSENT_INTENT_ASSIGNMENT` to its schema version 1 JSON with
`ingress_origin` and independently selected `role_scope_sha256`. Bind
`HOST_WAKE_CONSENT_QUEUE` to the SQLite Durable Object in the closed Worker
configuration. Its original slot consumes the installation, handoff and
nonce atomically. It writes the dispatch fence and erases the job body before
starting its private operator call. No automatic retry is allowed. The
signed HTTP 202 acknowledges scheduling only. Core verifies readiness
independently through its existing scoped authorization resolver. The
publish operation requires both fresh signed reads and correlates the final
original to the accepted intent before writing policy.

For the first key on an independently approved internal iPad installation,
schema version 2 commits to the entire authorized role before iPadOS generates
its App Attest key. Its role digest is SHA-256 of canonical JSON for the
ordered array `["DJC-HOST-WAKE-IPAD-FIRST-KEY-ROLE-V1", authorized_role]`,
where `authorized_role` contains every role field except the generated native
key identifier. This selector is scoped to iPadOS with sandbox APNs. The full
original role and native key remain signed by Core, immutable through queue
processing, and matched to the installed device and App Attest proof. The
existing exact role authorization and same-request signed reads stay required.

The closed Worker has no public or preview URLs. The checked-in private
service binding selects the named `HostWakeConsentPolicyPreparer`. The
production manifest must also independently bind the existing API D1
database, the existing independent HMAC authority, and exact
`HOST_WAKE_CONSENT_POLICY_RELEASE_ASSIGNMENT` data from
`deployment/host-wake/verified_iphone_release.py`. That verifier validates
the official protected Apple workflow, exact signed artifact and completed
physical installation before it can export release data. A submitted receipt
alone cannot populate this protected assignment. Release metadata contains
no private signing key or device bearer.

The preparer confirms the exact live independent operator grant and
verifies two fresh signed observations from the accepted Core original
before it emits the existing scoped HMAC body in the private job. It uses
the earlier real expiry from the retained display and independently
approved authority. The publisher separately rechecks consent and live
authority before persisting. If release custody or the grant is missing, a
job does not result in policy. A protected ingress must explicitly bind to
the named service; the API public Worker has no forwarding mount here.

## Current dispatch consent

Before a saved wake can reach APNs, the receiving Worker asks the named private
`HostWakeConsentOperator.authorizeWakeDispatch` entry for the current original.
The private entry reads the selected installation, saved issuer and exact
reserved wake from D1. It challenges Core at the fixed
`/api/djconnect/v1/host-wake/operator/dispatch-consent` route. The original Core
Broadcast task checks the registered child, the active Session, source and
channel consent before signing. Each signed response is bound to the exact
registered original, wake request and fresh nonce. The final D1 dispatch marker
and provider call must both fit the signed response window. A missing binding,
wrong response, expired original or local withdrawal prevents provider dispatch.

The protected `HOST_WAKE_DISPATCH_CONSENT_ASSIGNMENT` schema version 1 selects
`origin`, `installation_id`, `selected_ha_origin_sha256`, the distinct signing
keys `operator_private_pkcs8_b64`, `operator_public_spki_b64` and
`core_public_spki_b64`, and `origin_binding_sha256`. The origin commitment is the
SHA-256 of canonical JSON for the ordered array
`["DJC-HOST-WAKE-DISPATCH-CALLBACK-ORIGIN-V1", origin, installation_id, selected_ha_origin_sha256]`.
Signing keys belong to the paired installation and can be retained across Apple
builds. Existing proof, native role and signed-app policy checks remain in
force. The dispatch assignment alone grants no role and enables no public route.

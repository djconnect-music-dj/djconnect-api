# Generic signed Mac WidgetKit role

The new protected Mac scope is the pair `macos_internal` and
`macos_widget_internal`. The reviewed reader must verify that both rows came
from the same protected signed Mac app tree, source, build and expiry. The role
row names the exact nested extension `dev.djconnect.mac.track-insight-widget`,
distinct signed executable digest and `widgetkit` role. It cannot grant Ask DJ
or Moments, and the Mac alert descriptor cannot grant WidgetKit. The old
controller pin remains unchanged and cannot admit the new protected scope.

The descriptor accepts ordinary internal development signing only: exact Mac
team/bundle, signed development APS / sandbox APNs, independently required
production Apple App Attest, and the CDhash/no-environment signing-evidence
shape. The static signing shape is not device proof. The existing Apple
certificate path, nonce, RP, signed build, validation category 3, production
AAGUID/receipt and Mac SIP/Full Security ACL checks all still run. A separate
first-key continuation records production realm only after that verifier;
legacy development App Attest receipts cannot be reclassified based on
category 3 or static CDhash. The marked key cannot use the old Mac grant route.

The client uses the same signed project role suffix as other surfaces:
`macos` for enrolment and `macos` plus the exact signed build for reauthorization.
Generation swaps use migration 0043's existing counter/CAS/old-token scrub, plus
the Mac-specific mixed-realm check retained by 0044. A genuine later build
needs a new package descriptor as data, not new code or a build/device/HA
exception. Retired or expired first-key evidence remains fail-closed.

Migration 0044 preserves existing linked roles and rotations, and adds no
active role or configuration. Fixtures use distinct sandbox and production
P-256 provider keys and verify the exact sandbox WidgetKit endpoint/topic and
absence of production fallback. The package and Apple initial-verifier
boundaries are mocked; the assertion signature, Relay/D1 authorizations,
generation rotation and provider-intent checks are real. No actual signed Mac
package or device delivery is implied. Developer ID/public Mac releases are
not admitted by this development distribution profile.

## Read-only Core negotiation

POST `/v1/push/native/installation/issuer/project-widget-role/status` on the
existing Relay TLS origin. The exact installation credential and retained
native Core key are both required. Core signs the canonical JSON array
`["DJC-MAC-PROJECT-WIDGET-ROLE-STATUS-V1","POST",path,first_key_receipt,publication_operation_id,project_release_build,nonce]`.
The nonce is 32 random base64url bytes, signed by Core and echoed by Relay. Core
checks the reply against its current nonce, receipt digest and publication;
this lookup never issues a grant or consumes an assertion counter.

Before initial enrolment the publication is the still-live original.
After enrolment use the publication from the last successful grant receipt;
its old request TTL is no longer a role clock. The exact active credential,
pair, owner, consent, retained Apple status and project release still have to
match. A requested higher build is only a locator for an exact, eligible
catalogue entry, not proof the caller now runs it; no downgrade is allowed.
Actual reauthorization always uses its separate fresh successor publication
and exact signed Apple assertion. The short `expires_at_ms` is the response
freshness window (at most five seconds); `grant_expires_at_ms` is only the
upper bound from genuine saved Apple evidence/status and catalogue expiry.
A linked response returns exact stored predecessor `prior_grant_binding` and
`prior_source_binding` digests; only a verified initial request has both null.
Linked reauthorization preserves these scope identities across signed builds.
They are not caller inputs and do not replace the required Apple assertion.
No release authority configured or no admitted package means no positive
reply. Legacy Widget, Smart Stack and Mac alert associations are not inferred.

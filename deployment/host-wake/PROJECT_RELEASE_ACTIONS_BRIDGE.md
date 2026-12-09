# Keyless protected Apple release transport (unmounted)

The existing protected Relay catch-up job already has private repository access
using a short-lived GitHub App reader and a separately scoped D1 writer. No
new standing key, public URL, GitHub artifact attestation, or uploaded signed
development package is required by this proposed transport. No existing workflow
or credential is changed.

The small attempt-scoped role artifact carries the canonical descriptor strings.
Its independently located run-owned report names its artifact ID and Actions ZIP
digest; both bind run/attempt, controller head, the independent candidate source
and verifier revision. Provider data is checked for exact repository, controller
workflow identity, protected branch/environment and a single successful signing
job, plus immutable report/role digest, and exact attempt is reread. A signed
package's actual measured digest is carried in its descriptor; it is not the
redacted artifact ZIP digest. The initial transport verifies only projection of
internal iOS/iPad and Mac Ask DJ and Moments by default. A separate pinned
TestFlight scope in the controller policy and its independently verified
proof can support iOS/iPad Ask DJ/Moments plus optional native WidgetKit, not
ActivityKit or other roles. TestFlight requires production APNs and production
App Attest as separate facts. TestFlight WidgetKit must match the host per
platform, exact signed IPA digest, source, build, host executable and expiry,
and prove its own distinct extension digest and exact extension bundle. A
universal host/widget package can project iPhone and iPad from the same
binary. The protected Apple reader validates the host and widget signature
facts, but genuine final IPA extraction and exact role/lineage binding must
be qualified in the controller, not inferred from a fixture or from the
legacy upload workflow. Watch Smart Stack is a third explicitly pinned TestFlight+Watch scope, not
derived from ordinary iPhone/iPad WidgetKit. The exact protected Apple
reader must establish independent production Watch host App Attest and
the separately signed Smart Stack extension; older Widget APS/structure-only
evidence remains insufficient. Exact Apple team, Watch identities, production
APNs and App Attest, and signed Watch host/extension digests are separated
from other roles. Matching source, IPA digest, build and expiry plus an
iPhone companion record are required. No iPad-only, extension-only,
phoneWidget or fallback inference. A separate, explicitly pinned native Watch Moments scope checks one Watch host
projection, its precise signed capability and App Attest marker, no extension,
and production realms. The private intake stores the unchanged canonical bytes
and exact digest. The native owner uses that digest only with a current
independent retirement fence; the Smart Stack scope cannot supply it. This does not qualify exact
native first-key, linked actor, consent or scoped provider path. Mac's sandbox APNs and production App Attest proof are separate.
Its signed App Attest opt-in shape is explicitly CDhash-only,
without a scalar environment entitlement, not a production APNs or legacy development App Attest claim.
The bridge checks closed declared tuple, team, package/executable digest
shape, report/candidate binding, classification, and expiry. It cannot
independently determine actual signed bytes, provisioning or device keys
from redacted evidence; those are protected Apple verifier and subsequent
live enrollment obligations. No per-machine, per-manifest, per-build, or
public Mac fallback exists. Mobile universal-package projections must agree
on exact binary evidence; Mac cannot share a mobile record.

## One-time missing release control-plane work

1. Establish the stable protected Apple controller branch and pinned caller
   content, keep candidate SHA as data, and verify exact final Apple-signed
   bytes and role/entitlement facts inside the qualified protected Mac signing
   context before cleanup. Never upload development signing archives containing
   embedded private provisioning. Emit only the agreed two redacted outputs.
2. Independently authenticate exact caller workflow content and immutable
   verifier identity, and establish exclusive output control in that reviewed
   run. GitHub artifacts are associated with a RUN and do not identify their
   uploading job. Job name, protected environment, reusable-workflow metadata,
   and artifact digests do not supply this missing proof. Upload can use runner
   runtime authorization; denying the workflow token Actions-write scope is
   not sufficient. No untrusted app/candidate execution can be in a position
   to fabricate or replace the output. A stable isolated controller with
   independently verified caller contents or equivalent authenticated
   corroboration is required. Do not add a per-build caller-head allowlist.
3. Wire the authenticated control-plane check into private intake; it is only
   an explicit dependency today, with no default implementation. Integrate and
   qualify a scoped protected writer using existing D1 custody, validate
   descriptors with the actual catalog contract, and recheck trusted scope,
   exact current attempt, expiry and revocation atomically when writing. No
   provider credential belongs in this flow. Runtime enrollment/consent and
   effect checks remain separate. Existing workflows do not run this code.

The topology and write guard must be qualified before enabling, with a genuine
protected Apple workflow on a new app build and negative runs for foreign
caller, stale attempt, nonexclusive writer, output replacement, and altered
role data. An injected test proof does not qualify as operational evidence.

## Disabled production-shaped proof port

The optional controller authority port first verifies the GitHub App
installation scope through the same exact installation-repositories API the
existing Relay workflow checks. A reviewed local control-plane policy must
supply an immutable controller commit, exact workflow identity and content
digest, immutable tooling and verifier pins, and the expected sole job's
runner labels and complete successful step topology. Under that policy the
API proof checks the actual run coordinates and exact attempt endpoint, not
latest or a claimant's report. Only after matching the independently
reviewed controller, its exclusive isolated job and active release scope does
it permit the transport to read the two redacted artifact ZIPs.

No approved production policy or live caller is included. The isolation and
exclusive uploader facts are established by independent review of the pinned
controller and runner—not asserted by Actions metadata or inferred from step
names. Explicit local tests exercise a synthetic independently reviewed policy,
not actual deployment, trust qualification or Apple hardware. No additional
GitHub App permission is needed for an immutable controller commit.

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

## Private atomic writer adapter (not mounted)

`ingest_exact_project_release` takes an independently approved immutable
controller policy and a centrally assigned revocable catalog authority. Only
trusted composition can supply the existing scoped redacted Actions reader and
fixed D1 query custody. The adapter verifies the exact current run/attempt
through the monitored controller, keeps the measured role ZIP digest, and
inserts the whole admitted descriptor set into migration 0040 in one SQLite/D1
statement. It uses the same canonical descriptor/family/provenance digests as
the native runtime. A wrong or stale preflight does not reach D1; a conflicting
or retired existing role, expired descriptor, revoked authority or failing
insert prevents the whole batch. Identical replay cannot rewrite provenance.
There is no public call, provider port, default policy, or environment flag in
this adapter. Existing scheduled catalog ingestion remains unchanged.

The release owner still needs an independently reviewed, immutable same-job
Apple controller and qualified protected run with exact two redacted artifacts.
Only then may the trusted job pair its currently scoped Actions reader and
existing exact D1 query custody with the centrally approved policy and
authority. Use a provider-egress-denied canary on disposable D1 before opening
live custody. iOS internal/TestFlight host roles here remain the established
Ask DJ/Moments projection; no Live Activity admission is derived from alert,
WidgetKit or Smart Stack proof. Device App Attest/consent and delivery are
separate. No per-device, build or HA identity is a configuration input.

Private ActivityKit playback is an independent, default-unreviewed controller
capability: `private_activity_playback_reviewed` does not follow from a host
alert or WidgetKit policy. A qualified iPhone/iPad host projection may include
the signed `activitykit_playback_update_scope` field with the sole fixed value
`private_existing_activity_playback_v1` and the exact sorted role triple.
After the centrally approved runtime authority is selected, the existing
ordinary private-playback sender requires current generic membership for
the *same* retained signed source, final artifact and executable
as the existing enrolled update target. This is additive authority, not a way
to bootstrap a target from a catalogue entry. Exact scope and an existing
consented activity, key, session, realm and token remain mandatory; APNs
start, neutral updates, and terminal end gain no capability. A mismatched,
retired, ambiguous or revoked generic receipt cannot fall back while that
authority is selected. Never populate the pin until previously supported
private-playback release pairs have been verified with the protected adapter
and the isolated no-egress canary completes.

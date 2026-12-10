# Private shared native Watch Moments runtime

`shared-watch-moment-runtime.ts` runs its D1 selector twice, from an explicitly
wired named Worker RPC and the stable per-installation/receiver SQLite owner.
The exports and migration are dark by default. Do not make these methods a
public bearer route. The scoped Core machine signer signs one short-lived
canonical action/body digest; it is checked against the active installation
credential's enrolled Watch lifecycle key. No proof fields select the pair,
receiver, token, signed build, role, release realm or APNs target.

The private owner snapshot uses a distinct Relay signing authority, original
request nonce and at most five seconds of validity. Readback uses the current
native registration and independently confirmed actor preference. A current
retained first-key proof digest requires the exact consent, unretired signed
lease, and protected receipt reader; it is not inferred from a widget, ordinary
registration, or appearance of an OS token. The native alert uses the existing
same-owner protected publication and synchronous egress/negative fences.

Before approving any live binding, the protected control plane has to assemble:
* An independent signed **native Watch Moment** role release issuer with exact
  development/sandbox or TestFlight/production policy; no Smart Stack inference.
* An owner projection emitted from the independently verified installation, pair
  and receiver control path. Migration 0042 is empty and adds no writer or
  permission. A SQL row is not sufficient to open the service. Actor lease
  renewal and all owner/release/token/pair negative transitions need the same
  owner-side order before becoming externally observable.
* Distinct pre-key, post-key and owner-snapshot signers, the owned stable SQLite
  namespace, and core-only transport that resolves the same per-request pair.
  No trust is established by configuring a URL, boolean or a supplied owner.
* A genuine signed package/no-provider canary and separate real-watch delivery
  acceptance. The Workerd fixture uses two independent installations and real
  SQLite, D1 and P-256 signatures. Only signed release authority, the Apple
  App Attest verification boundary and the final network provider are simulated.

Exact APNs output remains the existing native `alert` topic
`dev.djconnect.ios.watch` and `DJCONNECT_MOMENT_V1` locator wire, not an iPhone
copy or a Watch widget reload.

The private `createSharedWatchOwnerProjection` is the atomic 0042 transition,
not the protected initializer. It returns no capability without independently
provisioned authority. Its positive path compares the committed ON revision
against the exact active lifecycle issuer and installation/receiver row, as
well as the independently selected native Watch release. One generation can
win; retired generations are not resurrected. OFF or retirement must first
latch in the exact stable actor; the conditional SQL then retires only that
owner tuple and leaves a tombstone. An absent authority, incomplete onboarding,
or unsynchronized actor is not repaired by adding a SQL row. The local SQLite
qualification (exact 0002/0012/0042) supplies synthetic trusted adapters and
does not prove an initializer or live provider.

### Central machine ingress (source only)
A dedicated, closed-by-default Worker factory is available in
`shared-watch-machine-ingress.ts`. It is not mounted on the public API or HA-dev.
The reviewed deployment supplies one canonical HTTPS endpoint ending in
`/v1/watch/moments/machine`, one Cloudflare Access team issuer, one project app
AUD and one project bridge service-token identity, plus a service binding to
the named Watch RPC. No shared service credential belongs in an HA install,
app build or caller payload. The ingress verifies the Access-signed
`CF-Access-Jwt-Assertion`; it does not mint it. Use a Service Auth Access
policy and block other entry points in the reviewed deployment. The exact
Access policy, credential custody and bridge identity are not provisioned here.

Send a POST with JSON exactly `{version:1,action,proof,wire}` (36,864 byte limit).
`proof` is the original P-256 machine proof and `wire` the original canonical
JSON value as text: exact 32-byte base64url nonce string for `pre_key_scope`,
`null` for `native_challenge`, and an object for other actions. The only actions are `owner_snapshot`, `pre_key_scope`,
`native_challenge`, `native_register`, `native_status`,
`publication_challenge` and `publication_dispatch`. Body limits are 256 bytes
for snapshot, 4,096 for publication and 16,384 for enrollment. Successful RPC
returns a 200/202 JSON object at most 32,768 bytes; 403 means denied, 404 means closed or
wrong route/method, and a 503 after forwarding means outcome unknown. A client
must not replay a possibly sent effect. No caller auth headers or Access
claims reach the RPC. The RPC and owning actor still verify the P-256 proof,
exact installation, owner, release realm, consent and one-shot effect.

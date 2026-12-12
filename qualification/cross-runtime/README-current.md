# Executable Core → Relay qualification (APNs intercepted)

Run `./qualification/cross-runtime/run-current.sh` using isolated test dependencies. The
runner archives immutable Git objects and verifies the exact Core review patch
before creating two temporary working copies. It needs no network, signing
identity, test device, real installation token or provider credential.

| Input | Meaning |
|---|---|
| `DJC_CORE_REPO` | Read-only Git repository containing the selected Core candidate |
| `DJC_CORE_REVISION` | Full Core commit SHA; runtime files are read from this Git object |
| `DJC_CORE_PYTHON` | Core test dependency interpreter |
| `DJC_RELAY_REPO` | Read-only Git repository holding the selected Relay candidate |
| `DJC_RELAY_TREE` | Full Relay commit or tree SHA; the runner resolves and archives its tree |
| `DJC_RELAY_NODE_MODULES` | Absolute path to Relay dependencies installed from the unchanged lockfile |

For historical review-only runs, an optional `DJC_CORE_PATCH` requires its exact
`DJC_CORE_PATCH_SHA256`. Leave both unset when the Core commit already contains
the reviewed changes. The test runner never uses pending edits from either
runtime checkout.

The optional `DJC_EVIDENCE_DIR` writes only the exact intercepted synthetic
Activity and Watch APNs bodies and redacted routes to an existing directory.
It does not retain generated assertion keys or proof material. Source clocks
in these frames are fixed to each capture; a decoder qualification can inject
a clock in that validity window.

- **Private Activity:** the mounted Python Core fixture sees a valid scoped
  playback event, generates a real P-256 signature and native UUID identifiers,
  and delivers the signed envelope to the bridge. D1 seeds the synthetic
  challenge the Core fixture was given; the regular Worker suite independently
  verifies true challenge issuance. The exact signature passes the public
  Worker handler and mutated progress, foreign HA and replay fail.
- **Native Watch:** Python's mounted stock Watch publisher produces an actual
  machine-signed challenge request. The named Relay RPC consumes the untouched
  proof with real D1 and DO SQLite. The new Relay challenge is signed by the
  same synthetic fixture key in Workerd; exactly one provider call is
  intercepted and replay is denied.

The Watch preference timestamp belongs to the fixture, preceding the captured
event. Nothing here authorizes deployment or claims real Apple receipt,
device delivery or live statuses.

- **Private Ask DJ (legacy iOS locator path):** the actual Core sender emits
  the bounded synthetic request; the Relay test registers two synthetic
  recipients in that installation and checks the emitted payload, expiry,
  and single selected target. The test spies on the entire provider fetch;
  it does not exercise the newer ordinary macOS consent path or assert
  on-device delivery.
- **WidgetKit:** Core's widget registration and replay-safe reload frames enter
  the Relay surface service with a synthetic APNs sender. The native project-role
  fixture runs the real Core request for iOS, iPadOS, macOS and watchOS. As in the
  Apple app, iPadOS uses the iOS widget wire platform but retains separate
  release admission. The exact provider destination, topic and content-free
  payload are checked.
- **Watch Smart Stack:** the watchOS case above exercises the distinct native
  widget role and complication, not the native Watch Moment alert path.

- **Ordinary portable signed wire:** the actual Core macOS Ask DJ and iOS/macOS
  Moments packets are decoded and their synthetic signatures independently
  checked with Relay's transcript code. This complements the provider fixtures;
  it is not an end-to-end admission or delivery check for those profiles.

This is local representative coverage for the five channel families, not a
protected joint-release attestation, a complete per-platform matrix, or proof
of physical Apple delivery.

### Positive Watch ingress under Workerd (diagnostic only)

Inside a loopback-only process sandbox, run `run-watch-positive.sh` with
the same exact Relay source and dependency inputs listed above. It verifies
the checked-in historical fixture bytes and overlays the added tests only
inside its scratch copy. Existing published test frames remain unchanged.

1. Mount the real ingress factory in Workerd and exercise seven operations
   over two synthetic installations. Revoke one; the other remains active.
2. Run the full native Watch suite, now passing real edge signatures into
   the actual native SQLite/D1 owner runtime in both synthetic realms.
   APNs and Apple attestation upstream are intercepted.

This work does not provision Cloudflare identity, exercise a physical Watch,
or replace the independent exact combined release proof.

### Exact compiled named private workers (closed rehearsal)

Compile exact clean Relay source with `deployment/watch-lifecycle/compile-integrated-closed.mjs`,
then run `node qualification/cross-runtime/check-compiled-edge-mount.mjs /absolute/relay /absolute/compiled <relay-sha>`
in a loopback-only process sandbox. The harness independently signs isolated
Access JWTs and a short-lived permit. First a separate forwarding control
returns 200 for each of the seven operations. Then the same exact compiled
Edge and custodian call the exact compiled named `WatchMomentRpc`, with the
real owner SQLite class bound: all seven must deny 403 without outbound
effects. The exact compiled Broker remains 404 even with Edge and replay
storage present. Its real named SQLite replay actor privately demonstrates
wrong actor denial, first reservation and repeat denial. It does not expose
a product fetch route.

This is exact closed binding and negative proof only. The positive
forwarding control is not admission. There is intentionally no positive
Broker → Edge → Authority request: the Broker's reviewed bridge and both
roles' shared runtime/operator selection are absent. A real protected
caller/permit issuer and release/owner/cursor custody must be established
before testing a positive protected path; restoring a route or attaching a
Cloudflare service binding alone cannot enable it. Never use this fixture as
joint release or production proof.

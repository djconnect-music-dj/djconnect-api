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

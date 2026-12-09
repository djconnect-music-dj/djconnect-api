# Executable Core → Relay qualification (APNs intercepted)

Run `./qualification/cross-runtime/run.sh` using isolated test dependencies. The
runner archives immutable Git objects and verifies the exact Core review patch
before creating two temporary working copies. It needs no network, signing
identity, test device, real installation token or provider credential.

| Required environment input | Meaning |
|---|---|
| `DJC_CORE_REPO` | Read-only Git repository containing protected Core commit `461ac66f06aa40545ebf90146563a624e7acee6c` |
| `DJC_CORE_PATCH` | Exact Core integrated private Activity and native Watch patch, SHA-256 `b7514a324d3c16d7355e3bc4f47e38363d8fdc1c95858592f656e9ccee64338f` |
| `DJC_CORE_PYTHON` | Core test dependency interpreter |
| `DJC_RELAY_REPO` | Read-only Git repository holding Relay candidate runtime tree `1da1baa2a8e1ca0106f406836364a56489a88262` |
| `DJC_RELAY_NODE_MODULES` | Absolute path to Relay dependencies installed from the unchanged lockfile |

The optional `DJC_EVIDENCE_DIR` writes only the exact intercepted synthetic
APNs bodies and redacted routes to an already existing directory. It does not
retain generated assertion keys or proof material. Source clocks in these frames
are fixed to each capture; a decoder qualification can inject a clock in that
validity window. To intentionally requalify newer inputs, explicitly set
`DJC_CORE_REVISION`, `DJC_CORE_PATCH_SHA256`, and `DJC_RELAY_TREE`; the runner
prints and tests the resolved tree.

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

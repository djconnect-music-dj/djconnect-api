# Project-global readiness fence (source review, not mounted)

The common runtime readiness verifier validates one P-256 controller
signature on a closed canonical state. The independently supplied protected
pins include Relay source/tree, Watch source tree, controller tree, Final run
and integrated artifact digest. Exact provider custody fingerprints are tied
to role and sandbox/production APNs realm; none can be copied to the opposite
realm. The five umbrella channels keep independent native Watch Moments and
Smart Stack roles. All five controller mirrors (API, private writer, Watch
broker/edge/named authority) must have one matching signed active generation
and reviewed workload/binding measurements. The executing worker rechecks
its actual mirror against that signed row. No credential bytes, owner/device
IDs, build allowlists or HA host inputs belong here.

A valid signature is necessary but insufficient. The separately trusted
acquire adapter supplies active state digest + generation and a held,
synchronous pre-effect currentness witness for that exact identity. With no
mounted reviewed adapter, no bytes from the operator, caller, environment or
copied artifact can open the gate. There is no async “current” or cached status
fallback. Abort, backward clock, expiry (15 seconds maximum), superseded
generation/digest, and runtime binding drift all close the held fence. A
controller issuer cannot grant any individual route, App Attest, D1
registration, consent, per-owner state or APNs provider function.

## Future wiring to review, not included

- Select the shared gate first for the **new project** Worker/actor paths.
  Ordinary project Ask DJ/Moments dispatch already has last source/consent
  checks; pass the acquired generation fence to its exact provider guard.
  Private ActivityKit project playback has a narrower target and final SQL/
  provider guard. Keep neutral/end and existing disabled/legacy behavior
  unchanged. Catalogued WidgetKit/Smart Stack enrollment and renewal still
  verify the role-signed build, owner, pair/consent, and counter/D1 fences.
- createReviewedWatchProductionAssembly is the authoritative runtime
  composition seam, not public API. The per-request Watch RPC and same-owner
  SQLite actor need the same acquired generation before accepting enrollment,
  snapshot, or dispatch. The reviewed broker and actual protected Access edge
  need their own mirrors and corresponding currentness fences. Runtime
  assertEnabled, broker assertCurrent, and provider entry must not rely on a
  successful frontend read. Source and realm signed role proof stay separate.
- ingest_exact_project_release needs the same protected controller
  generation in its separately atomic writer authorization path. Checking a
  local Boolean before awaiting D1 does **not** make a write atomic. Use a
  generation/fence upheld by protected custody and the exact database
  mutation; do not broaden the existing catalogue writer or create
  request-supplied pins.
- The actual admission/currentness port is intentionally unmounted. A static
  function returning undefined, short-lived JWT, environment variable or an
  eventually consistent remote/D1 read does not supply cross-Worker causal
  retirement. Real initialization must put owner and provider negative
  transitions in the same actor order, with reviewed controller admission
  lease and authenticated mirror evidence under the private service topology.
  Current 6f6 normal and Watch artifacts do not have these ports. This source
  must not be used to call them ready or deploy the legacy preparation package.

Run the fixture tests offline using the locked Relay Workerd toolchain:

    node --test deployment/watch-lifecycle/common-runtime-readiness.check.mjs
    node deployment/watch-lifecycle/common-runtime-readiness-workerd.check.mjs /absolute/path/to/exact-Relay-toolchain

The Workerd test creates only transient fixture signature material, injects a
monotonic generation fence in one isolated test and intercepts all outbound
traffic. It is not a real centralized protected control plane or live canary.

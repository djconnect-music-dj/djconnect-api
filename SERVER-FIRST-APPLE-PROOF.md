# Apple five-channel server-first proof (offline only)

Base: Relay 6f6ae6b430447369c213500fb11ff22f9d800148. Apply the harness-only
patch to that exact source, install lockfile dependencies normally, and run
`./run-server-first-apple-proof.sh`. This opens only local Workerd fixtures
and ephemeral test D1. All suites have a default fetch trap (count must be
zero per test); positive controls deliberately replace fetch with in-process
software-provider mocks and make assertions before/after sending. This
never checks a live account, DNS target, credential or device.

- **Ask DJ / Moments:** actual existing portable and legacy routes from
  `moment-outbound-proof` and `index`, including a valid-shaped configured
  project Mac challenge with empty/foreign catalogue, wrong realm, scoped
  markers, withdrawn consent, replay, and known legacy exact receiver. The
  Mac project test checks both categories and mock APNs causality. Native
  Watch Moments separately exercise project digest plus owner/fence,
  authenticated Access source/HA identity, first-key purpose separation,
  and no dispatch for OFF/pending/foreign/rotated groups.
- **WidgetKit:** real Worker native first-key, issuer/enrol/reauthorization,
  D1 retained scope and exact provider seams for iPhone, iPad and Mac.
  Empty catalogue/no pin, wrong build, cross-install auth, previously
  saved role withdrawal and revoked publisher authority are covered by
  `native-installation-surface` and catalogue negatives.
- **Live Activities:** existing-only exact target in sandbox and production,
  authenticated transport, configured empty catalogue, mismatched source,
  wrong realm/installation, and expiry/final dispatch fences. The existing
  neutral path is a separate positive control; no remote start is enabled.
- **Watch Smart Stack:** separate widget-role path using actual Workerd
  and D1, wrong holder/authority/realm/extension/receipt/retirement denied.
  Distinct signed descriptor mode is not a Watch notification privilege.
- **Whole catalogue:** one explicit empty-state test evaluates all five
  channel families in the same actual D1, with a syntactically valid
  protected pin fixture. Wrong bundle/build/realm/role do not fall back;
  no role row written and no provider allowed. Other existing suites
  assert zero transport attempts on their own rejected branches.

This is not one protected deployed server artifact. Source fixtures use
synthetic proof/authenticated-port substitutes, not actual Cloudflare Access
policy, auth owner, provider credentials, signed releases or production update.
The separate integrated builder must replay/attest the exact artifact,
binding bundle and protected machine scope in approved staging. Do not copy
an offline signed test fixture into the catalogue or convert this run into an
activation receipt. Actual app consent/enrollment/device-surface tests come
later; a new Apple build is not needed to verify these route gates.

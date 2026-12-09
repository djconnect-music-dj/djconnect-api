# Apple project push release catalog: offline keyless review

| Apple release lane | Catalog / transport coverage | Genuine release admission |
| --- | --- | --- |
| iOS/iPad internal development, Ask DJ + Moments | Strict profile plus stable-controller redacted transport fixtures | Disabled: independently verified caller/sole-writer control-plane port and protected writer not connected |
| iOS/iPad TestFlight Ask DJ/Moments and native WidgetKit | Closed transport under separate explicitly verified TestFlight scope; WidgetKit binds exact signed IPA/host and distinct extension | Disabled: final IPA producer binding, independently verified control-plane port and protected writer not connected |
| Internal Mac Ask DJ/Moments | Same strict protected redacted transport fixtures; sandbox APNs / production App Attest, exact CDhash signing shape | Disabled: independently verified control-plane port and protected writer not connected |
| Watch Smart Stack | Exact separately authorized TestFlight+Watch transport with independent Watch host and signed extension, same IPA and iPhone companion | Disabled: production Watch signed host proof must actually pass in a qualified final release; no controller/writer connected |
| Native Watch Moments | Separate exact Watch-only protected Actions scope, canonical Watch host and signed native capability markers, role-restricted catalog and private owner resolver | No deployed issuer or writer binding. Exact device first-key, same actor, consent and provider qualification remain separate |
| ActivityKit ongoing updates; public Mac push and Mac WidgetKit via this bridge | Not admitted by protected intake | Disabled; separate qualified signing/runtime role required |

Use the existing protected Actions-reader/D1-writer model, not a second
signature architecture. The initial lane verifies only redacted outputs of
an independently authenticated stable Apple release controller. Every changing
candidate app source SHA is release data, not a new pin. No route, token scope,
scheduled workflow, package retention, release or currently supported consumer
behavior is changed. Migration 0040 creates empty independent storage.

The closed catalog stores immutable canonical device-free release descriptors
and provenance digests. Source, package, host executable, distinct extension
executable when relevant, role, platform and APNs/App Attest realms must
match verified release evidence. Requires exact role membership; no old-table
fallback, per-build allowlists, HA identifiers, or host labels. Unknown,
expired, revoked, duplicate conflicting and retired evidence fails closed.

See [protected keyless control-plane requirements](../../deployment/host-wake/PROJECT_RELEASE_ACTIONS_BRIDGE.md).
There is no deployed controller authority policy and no production adapter between the Python transport and TypeScript
catalog writer, and current Actions metadata is not authenticated uploader
authority. Do not mount intake until an independently verified control-plane
port and protected writer integration are qualified together. Retain all
existing on-device Apple proof, pair/generation/consent/replay, and atomic
catalog currentness checks before any effect: catalog membership by itself
never grants recipient access, registration, or delivery.

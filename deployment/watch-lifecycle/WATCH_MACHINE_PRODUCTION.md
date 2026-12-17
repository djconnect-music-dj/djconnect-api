# Central Watch machine route: protected production preparation

This exact-source artifact is **not deployment permission**. Default packaged modules are
deny-only. Do not edit the closed configs into an active per-HA route, put a
project service token in HA, use the HA-dev preference Worker, or expose the
private named RPC as a fetch endpoint. Build the final reviewed artifact for all
five push channels, with Watch activation linked to that same release, not to
this source-preparation archive.

## Provision in this order

1. **Independently identify the central project bridge.** Use the authorized
   Cloudflare account's Zero Trust readback to confirm an existing protected
   bridge or provision one once for the project in the approved execution
   lane. The connector must already authenticate the paired installation
   independently and forward the original Core P-256 proof. The reviewed
   broker source below is an implementation candidate if no existing bridge
   can be proven to meet that contract. Attach one Service
   Auth policy to the exact HTTPS host and path. Read back team JWT issuer,
   application audience and service-token Client ID; record only the resource
   identities/digests, not tokens or private material. No new per-HA config,
   Access service secret, cookie, wildcard route, or unverified caller header.
   Reserve the project credential to the trusted central broker. Do not expose
   the public API or HA-dev as a fallback.
2. **Resolve the actual private target.** Bind the edge Worker only to the
   reviewed `WatchMomentRpc` entrypoint on the private Worker. Do not use
   anonymous fetch, app bearer credentials or a user token to select a tenant.
   On the authority deployment bind `DB` to the independently verified central
   Relay D1 and `WATCH_MOMENTS_OWNER` to its stable per-installation/receiver
   SQLite owner class `WatchMomentOwner`. Obtain protected readback for resource
   identity/ownership, schema/collisions, rollback and the exact migration
   ledger. Migration 0042 cannot initialize authority or backfill rows.
3. **Configure independently verified authorities.** Bind the signed native
   Watch TestFlight release producer (role `watch_moments` → `watch_moment_alert`)
   and its atomic currentness/retirement fence. For sandbox use a separately
   qualified native Watch development intake, never the TestFlight receipt or
   Smart Stack/widget authority. Privately wire the committed pair/machine
   installation issuer and owner projection. Pass that writer a positive
   admission from durable pairing and the exact consent epoch; require an
   ordered owner negative before OFF, token rotation, or retirement can
   become visible. Both ingress RPC and DO use the same reviewed selector.
   A poll of D1 flags, APNs token match, shared Access identity or boolean
   cannot substitute for these authorities. Provision disjoint snapshot,
   pre-key, post-key and owner lease signers and protected APNs realm slots
   by existing custodians; never export the values.
4. **No-provider qualification and commit-bound release.** Use the qualified
   protected Apple receipt, independently ordered installer/fence and two
   authorized independent synthetic or designated qualification HA identities.
   Verify each of seven exact RPC actions over the real protected bridge,
   owner and token retirement blocking, stale/foreign/replayed action denial,
   signed snapshot, closed direct HTTP and disabled public fallback. Intercept
   APNs before provider effects; record no-provider egress and Cloudflare
   resource identities/digests. Run all-five preflight against exact
   protected source/Final, applicable canonical operational manifest,
   encrypted binding metadata, actual D1 ledger, rollback and permissions.
   Never substitute sandbox credentials for production. Request approval
   for the exact combined artifact if required by the owner controls.
5. **No partial rollout.** Publish/activate only through the protected
   canonical deployment controls for the combined release when both sides
   and all gated channels are ready. Verify actual active source and
   separately qualified genuine Watch delivery after rollout. A build artifact,
   role-signer match, synthetic dispatch or upstream HTTP 200 is not delivery.

No repository evidence identifies the actual central project Access application,
protected bridge or the live same-owner authority. The artifact records these
as missing instead of populating identifiers from test fixtures or guesses.
Provisioning and a no-provider server preflight only require protected
resource/issuer readbacks and the approved staged actors; they do not
require installation of a new Apple build. Genuine signed-device delivery
remains a separate acceptance check, not proof of the server bindings.

## Core-facing project broker (separate from the Access edge)
The code composition point is `createReviewedWatchBrokerWorker`. Trusted
deployment supplies the protected production authority and one fixed broker /
different edge origin, plus the private `WATCH_MACHINE_BROKER_REPLAY` SQLite
actor. No access audience, server identity, host or delivery is inferred. The
default product Worker remains closed. Publish only under the existing
all-five approval and private-resource readback.

Core sends the exact bounded machine request with no shared credential. The
broker verifies the original P-256 proof against the live installation
credential, Watch lifecycle issuer and owner-pair fence, verifies the
independently selected native Watch release, and atomically spends the
operation in the stable scope-specific broker SQLite actor. The same signed
request cannot be replayed via a different valid ECDSA signature. It loads the
project Access identity only after acceptance, from protected server custody,
and sends the exact request bytes once to the separately pinned Access edge.
No redirect, client-supplied auth, browser fallback or retry. Verification in
the edge RPC and actual Watch owner is retained; the broker replay journal is
not the APNs delivery ledger. Use an egress-disabled qualification run with
two independent installations before any public route, rotation or device test.

The reviewed Broker bridge adapter copies one exact scoped selection, checks
it again around the private credential read, and pins the Edge origin/path
in code. The immutable revision ID identifies the reviewed recipient
selection; it is not itself a signer or a substitute for the protected
currentness callback. The generic Broker reads the selected secret only
after signed routing preflight and its SQLite spend. If the selection
changes during the read, no bytes reach Edge and the spent request cannot
be retried. Default code supplies no custody adapter. The protected
deployment must furnish a genuine scoped selection and fixed transport, and
deliver the existing authorized Access credential directly to the selected
private Broker-only secret slot. Never put it in app/HA config, GitHub
repository variables, the Edge or Authority Worker, fixtures or logs.

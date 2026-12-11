# Private Core Watch ACK operator trust selection

This is an unmounted verifier and selector, not a cursor service, permission
grant, signing service, upload, or deployment. Default production Workers
remain closed without reviewed adapters.

## Approval envelope, kept separate from release qualification

Approve one package for one exact stable Watch actor: package ID, protected
Core and Relay source SHAs, full installation/receiver/incarnation/epoch and
machine/pair/profile coordinates, owner/device/credential, the distinct
operator and Core ACK public key IDs and RFC 7638 P-256 fingerprints, issuer
and expiry. No raw bearer, private key, user token or production config is
input. The review envelope has an ES256 signature over the exact canonical
body and the scope DJC-WATCH-CORE-ACK-OPERATOR-TRUST-PACKAGE-V1.

The actual operator and Core-signer public keys must come directly from
separately designated custodians under the approved protected review. Their
proof of possession and scope are checked before the independently held
review root attests the package. The protected environment reviewer
authorizes selection; they do not have to disclose or manually use the
runtime signing keys. No production trust roots are provisioned by this
change. Edge, Access, APNs and release-evidence keys are different purposes.

A different independent cursor root signs a fresh request challenge, exact
package digest, actor name and selection digest, and its *current* immutable
restore epoch, revision, head digest and state. It signs the purpose
DJC-WATCH-CORE-ACK-NONROLLBACK-CURSOR-V1 for a window of at most six seconds.
The authoritative externally retained head must match the synchronous
locally installed actor cursor exactly. This is compare-only. Old/replayed
cursor signatures, restored old snapshots, mixed roots, changed selection and
withdrawals deny. The actor captures the selected operator only while its
copy remains current; it needs the separate withdrawal-only state for a
revocation, not permission to reinitialize.

## Required trust package provider

Source evidence from the existing post-merge GitHub publisher belongs to the
internal release/prerelease tag and qualification artifact. Its identity,
audience, immutable evidence format and post-merge timing do not support a
live Watch cursor or globally stable one-use spend. The absence of overwrite
in that job is not an independent monotonic storage or restoration claim.
Do not place Watch cursor/lease entries into that namespace or repurpose its
credential. A future custodian could be approved to supply a **separate**
purpose, issuer, ACL and stable namespace with an independently authenticated
fresh challenge signer and linearizable durable retention outside the actor
restoration domain. No such hosted service is wired here.

To qualify that provider without deploying, request a challenge-bound head
from the independently approved namespace and verify both public root
fingerprints and signatures. Compare the signed externally retained epoch,
revision and head against real SQLite before and after restoring an older
disposable fixture. Prove older receipts and retired operator selection
cannot be reopened or retried. The hosted adapter must publish/synchronize
revocation in the authority actor *before* related state changes can be
observed elsewhere. A local SQLite fixture and a stock release artifact
cannot establish that hosted custody.

Even after the trust package is approved, the private authenticated command
and selection bindings, exact Apple release/first-key recipient authority,
operator revocation ordering and Broker bridge/replay still need reviewed
wiring. Private version staging may only create dormant authority/broker
versions after separate write custody and immutable readback. It cannot
change a public route or active version or send APNs.

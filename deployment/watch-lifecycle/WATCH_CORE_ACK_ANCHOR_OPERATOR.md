# Private operator for the Core Watch ACK anchor

This unmounted source adapter gives the previously read-only stable actor
anchor a real operator command verifier. It uses two independently selected
pinned P-256 public keys: one operator authenticates an exact initialization
or withdrawal; the other is the Core ACK signing identity the actor will
recognize. Key IDs, exact JWK digests and roles must differ. Neither key,
actor scope nor enrolled pairing may be selected by the command body.

The envelope is {kid, body, signature}. The body is a canonical JSON string;
the signature is raw P1363 ES256, unpadded base64url, over canonical
["DJC-WATCH-CORE-ACK-ANCHOR-OPERATOR-V1", kid, body]. Exact body fields:
v, action, revision, issued_ms, expires_ms, selection, core_kid,
core_fingerprint. Selection is the reviewed stable dispatch scope, owner
hash, device, credential, machine generation and exact Core pairing
coordinates. The body window is at most 30 seconds.

Independently selected, synchronous actor-local currentness is checked
before and within each transaction. The first install reserves a closed
slot, then may publish that exact slot only after durability and another
currentness check. Unknown acknowledgement cannot give a second install
permission. A matching withdrawal terminates either a pending or active
slot, latches revision 2 and closes captured or future Core ACK verifications
without polling D1. This adapter does not authorize rotation or reopening a
retired slot, create a recipient, qualify an Apple first key, or send APNs.

**Next independently provisionable prerequisite:** approve one protected
operator trust package for the selected stable actor/installation. It must
pin the actual distinct operator and Core-signer public keys and an
independently authenticated, non-rollback current selection/restore
authority. Its adapter must synchronize withdrawal with the selected actor,
including on recovery; a test key, request field, Worker configuration
boolean, or D1 row is not a substitute. Keep the command ingress and the
factory unmounted until that trust package and its readback are verified.

The Workerd fixtures generate ephemeral keys, use genuine actor SQLite,
check interoperability against the existing independent Core ACK verifier,
and prove a withdrawn or uncertain original slot cannot be adopted. No
hosted wiring, trust package, workflow dispatch, provider, or route is added.

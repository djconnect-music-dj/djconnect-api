# Ordinary iPhone and iPad alert consent

The source registry accepts the Core proof defined by Core commit
`30db941ede24126937a41727704b1bcda22d4342`. It supports Ask DJ and app Moments
as separate choices for an iOS device. The relay verifies the P-256 signature
against the retained neutral pairing, its live signed Apple distribution, its
installation credential, and the original device and Profile bindings.

The registry requires a current encrypted registration for the same
installation, device, Profile, iOS topic and APNs environment. Profile ownership
comes from the existing registration's Moment owner binding. A registration
with only a Home Assistant user hash remains outside the new registry until its
Profile is independently established. Registering requires the matching APNs
token in memory and withdrawing requires the exact preceding registration ID
and consent generation.

The D1 write consumes a short challenge while atomically comparing the current
receipt for the same channel. A new enabled choice receives a new opaque
generation. Withdrawal preserves the preceding generation and marks it
withdrawn, allowing a later explicit opt-in to replace it. A duplicate
operation can recover its exact current receipt through readback. A later
choice supersedes that receipt. The per-channel ledger stores scope identifiers
and hashes.

The registry has no public HTTP mount or sender selection. The matching HTTP
contract must convey the ephemeral APNs token for registration and provide an
authenticated status lookup. Sender admission still needs to enforce the
confirmed channel receipt alongside its existing currentness checks. The
legacy registration, status, withdrawal and send routes continue to serve their
current callers.

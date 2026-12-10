# Watch Ask DJ current-owner proof primitive (not mounted)

This does not change legacy status, Apple attestation, token issuance, or
notification delivery. Stock Core uses an ownerless installation bearer.
Optional legacy token or registration owner labels are not issuer trust.
The protected native Watch Moments owner projection requires a different
role/release and opt-in and must not be used as Watch Ask DJ authority.
A WidgetKit or Smart Stack proof is also the wrong purpose.

A future protected, independently authenticated current Watch **Ask DJ**
owner proof issuer selects one retained installation credential ID and token
digest, native Watch device, registration, HA user, immutable pair/profile
and current independent Ask DJ consent revision. Its separate role key PIN
and revocation-gated synchronous lease must come from the protected authority,
not from any field in the proof. Only this authenticated ingress may supply the
independently selected exact scope to the unmounted verifier. It also supplies
a caller-transparent same-request 32-byte challenge, not a requester-selected
key or identity. Wire is bounded closed JSON and P-256 raw 64-byte signature
over the purpose-specific canonical transcript, exact POST/status route,
role, scope, issuer generation, challenge and clocks. It is read-only and
usable for at most 5 s; not a replay/dispatch credential, grant or route.
The future caller obtains a fresh challenge and rechecks the verified lease
before/after the atomic D1 current registration + consent read; revocation or
authority/key/pair replacement must invalidate a captured lease. Never return
a positive for an unbound stock bearer simply because a caller copied an owner
label. No endpoint, host service, schema, issuer, key or live trust is added.

Local Workerd tests exercise real WebCrypto P-256 with ephemeral synthetic keys
and synthetic independently selected authority facts only. None of this is
an Apple signed device, actual authority, physical Ask DJ or provider result.

The separate stored-row witness only produces internal stored-candidate
evidence. The stock status endpoint and request types remain byte-identical
to protected main: the fifth Ask field is rejected, and there is no public
Watch Ask readiness response. The witness is not a trusted issuer, and these
pieces do not mount or create one.

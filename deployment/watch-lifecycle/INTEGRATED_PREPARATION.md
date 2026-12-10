# Integrated Relay preparation artifact

This module joins independently authenticated normal API and Watch preparation
archives into one deterministic deny-only staging artifact. It is not a
deployment workflow or an activation command. The original normal API tar stays
byte-identical inside `attested-inputs/`; its production profile is not emitted
as an active config. The Watch edge/broker/authority closures are preserved and
the API preparation endpoint is a separate 404-only Worker.

A future protected release workflow is the only allowed caller. Construct
`Readback` from authenticated exact GitHub repository/source/tree/Final and
artifact ZIP+inner digests, the immutable migration list, and verified existing
rollback coordinates. The builder does not promote arbitrary JSON or
environment variables into trust; no direct command-line loader is provided.

`select_protected(readback, input_set_digest)` is an independently authenticated
protected selector for the exact reviewed binding and controller inputs. With
no mounted verifier its default is `CLOSED_PROTECTED_SELECTOR_UNBOUND`. A vetted
joint no-provider result may be bound by `verify_joint(selector)` only if the
same source, tuple and exact same reviewed control plane are proved. Verify all
five channels, all seven Watch machine operations, two independent HA/pair
scopes, denial paths and no provider attempts. A successful result binds the
redacted evidence digest only; it never creates route values, token custody,
releases or deploy permission.

Any future active artifact still requires separately reviewed runtime assembly,
protected resource currentness/owner negative ordering and a proven common
activation gate. This module changes neither official legacy packaging nor
rollback; the ordinary and Watch build workflows do not call it by default.

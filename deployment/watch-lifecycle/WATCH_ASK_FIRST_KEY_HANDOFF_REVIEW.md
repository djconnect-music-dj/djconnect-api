# Unmounted Watch Ask DJ first-key handoff

The Swift first-key bridge asks a protected issuer for exact role
watch_ask_dj_first_key; caller provides only its exact Apple reply and repeats
that chosen scope/operation. This adapter does not trust a Boolean from Apple,
a generic bearer, local pairing token, legacy registration, Smart Stack,
native Moments or the Watch Ask status signing key. The verified source role
is separately scoped and named watch_ask_dj_alert, with exact signed native
Watch app, build, launch category and separate APNs/App Attest realms. It does
not infer one realm from the other. The protected capture must independently
select current installation, registered native Watch recipient, live exact
pair/owner/Profile and independent explicit Ask DJ consent. A legacy default
category, absence, a request body owner label, or Moments consent cannot issue
that grant. No live production trust is configured here.

Compute the Swift protectedClientDataHash with SHA-256 of exact canonical
role transcript and one original nonzero 32-byte issuer nonce/operation.
Pass the transcript **preimage**, not its digest, to the actual existing
Apple verifier adapter because it hashes clientData internally. This avoids
double-hashing the Apple nonce. The new handoff expects the exact
APPLE_ATTESTATION_AND_RECEIPT_CRYPTO_STATUS_ONLY_NO_ENROLLMENT result shape
from the isolated existing verifier interface. Exact app/checker policy and
separate AAGUID/live receipt evidence remain external trust inputs. Never
trust a claimed key or signed build without these cross-checks. The retained
SPKI is independently P-256 checked, its raw point SHA-256 must match
Apple keyID, and the same SPKI is rejected if already assigned to status,
Core or Moments keys by the independent custody authority.

Reserve the exact original challenge once before attempted external
verification; atomically retain only a role-specific data receipt against
same spent attempt, currently valid consent and unspent unique key. Scope
expiry is bounded by the independent owner/release/consent horizon and
Apple evidence and status expiry; the challenge has a separate <=5s window.
A failed/revoked/uncertain attempt is not retried. The retention result is
not an owner status signature, push role authorization, or device delivery.
There is no mounted route, durable production table/migration, permission
change, provider call, or actual Apple approval. Actual first-key verifier
and protected issuance/retention authority are injected interfaces only.

Local tests use actual Workerd/D1 for one-use concurrency and real WebCrypto
to model exact attestation transcript checking; they never invoke Apple's
App Attest service or deem a synthetic signer equivalent to Apple's roots.

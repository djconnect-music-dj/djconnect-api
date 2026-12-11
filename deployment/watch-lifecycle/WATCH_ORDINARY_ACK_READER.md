# Private bounded Watch ordinary-ACK receipt

The optional source adapter `createWatchOrdinaryAckReader` exports no Worker
entry point. Stock API registration responses are unchanged. The reader is
not an enrolment, valid delivery recipient, or authority to write or publish.
It returns only the exact short-lived sanitized receipt plus its canonical
digest, after reading the still-current ordinary registration and comparing
its nonce hash. The claim repeats those checks and retains its exact D1
compare-and-set. A receipt is not a live authorization after its read.

A protected caller must bring an authenticated, independent, role-scoped
verification result for purpose `core_fresh_watch_ordinary_ack_reader_v1`,
including the current enrolled reader and pairing selected out of band,
original operation, already observed registration, installation/receiver
scope, owner, device, exact active credential, token hash and short expiry.
Its synchronous currentness check must be local to that stable receiver
actor and read the authoritative revocation fence there. Verifying a D1 row,
an ordinary Apple bearer or an incoming request field is not independent
reader authority.

Still absent in hosted execution: the private Core same-write/write-ACK and
receipt-read transport with distinct reader identity, the protected public
key/pair anchor installer under an independently authorized owner/operator
(effective withdrawal and restore fences), and the independent review-backed
Watch release/recipient issuer. The release issuer must read independently
verified exact release owner/role/realm/build status from its custodial
catalog. It must not mint a native recipient simply because an ordinary
receipt was read or staged. The runtime adapter also needs a genuine
owner snapshot signer, actor configuration and recipient currentness
contract, and Broker still needs the exact protected bridge identity,
named edge/authority RPC wiring and stable one-use replay actor. Those
are distinct approvals and no product pipeline is opened by this change.

Run the existing Watch restore Workerd/D1 tests; the private conditional
read covers exact write, rotated nonce/re-ACK, wrong actor or operation,
authentication/expiry, no raw secret disclosure, and withdrawal during D1
readback. The existing stable SQLite and D1 stage tests remain separate.

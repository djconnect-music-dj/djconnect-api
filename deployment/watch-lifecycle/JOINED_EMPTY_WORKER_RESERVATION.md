# Protected empty Worker reservation: callable integration

`execute_protected_create` first reruns the canonical protected GitHub
manifest, run/attempt and immutable artifact checks. It then binds the actual
immutable workflow blob, receipt ZIP digest, Core source/intent digest and
account to the isolated runner. A distinct write-run approval and live
independent route closure remain obligatory. The read-only receipt conveys
neither. Any unverified existing resource in the review refuses the callable.

Before any POST, every name must pass preflight. Existing confirmed resources
require independently authenticated confirmation, matching external spend and
closed provider readbacks. Unknown spend in either custody domain stops the
entire preflight, even for the final name. New names require local and external
durable one-use spend before an independent writer broker can release the
short-lived scoped grant; live approval and route custody are rechecked
around the actual metadata-only request. The transaction verifies closed
provider state by name and immutable ID before confirming. Lost responses
remain spent/unknown. Successful reservation receipts cannot activate anything.

No hosted wiring has gained effect authority. The callable requires separately
provisioned, reviewed protected owner/run authority, current route/absence
reader, durable external append-once witness (separate restore domain),
durable verified confirmation receipts and independent scoped token broker.
The hosted command has none and still returns its explicit denial; mock
dependencies have no operational standing. No token should be created before
the custody and exact owner scope are independently approved.

Offline: run `python3 -m unittest -q test_execute_protected_empty_worker_reservation
test_protected_reservation_custody test_cloudflare_empty_worker_writer
test_verify_empty_worker_reservation test_reserve_private_worker_names`
from this directory (one command, join the lines).

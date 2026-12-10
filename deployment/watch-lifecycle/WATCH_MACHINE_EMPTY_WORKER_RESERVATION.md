# Protected empty Worker reservation (source-only draft)

No hosted deployment or supported create path is introduced by this
proposal. The prospective canonical workflow is
`.github/workflows/watch-machine-empty-worker-reservation.yml`.
It runs only by manual dispatch on exact protected main, in the existing
`watch-machine-production` environment with independent owner review.
It is separate from all combined Relay builder and deployment workflows.

- **Dry-run:** Actions and Contents read. Authenticate exact current
  protected Core/Relay sources and the bounded current protected Core
  intent at `docs/release/watch-machine-production/EMPTY_WORKER_RESERVATION.json`.
  Only the expiry/approval-bound digest of the privately injected scope
  pins is in that manifest. A separate read-only credential and approved
  immutable existing account anchor permit only fixed [Get Worker](https://developers.cloudflare.com/api/workers/methods/get/)
  HTTPS reads for that anchor and exactly the three reserved names.
  No raw provider response, credential, account/worker identity, or
  record is exported. Redirects/auth errors stop. An HTTP 404 is recorded
  as requiring independent account-valid absence; preliminary empty
  metadata still requires route closure and an authenticated prior receipt.
- **Create dispatch:** Different restricted job, no Cloudflare credential
  at all in this source. Require an authenticated prior completed exact
  workflow/run/attempt and immutable GitHub ZIP ID/digest, matching the
  same exact Core intent, closed canonical receipt bytes and names. Then
  fail closed at `RESERVATION_PROTECTED_WRITE_ADAPTER_UNAVAILABLE`.
  A read-only receipt cannot grant absence, scoped writer, lease or live
  creation. No resource can be created through this workflow revision.
- **Reusable transaction:** `reserve_private_worker_names.py --dry-run`
  is also a credential-free, offline inspectable exact plan. The callable
  `reserve_exact_three` is unmounted and requires independently authenticated
  account/approval, read-only and effect principals, authoritative exact
  prior receipts, closed route scope and observation before/after, and a
  durable once-only operation journal. No adapter is registered. An uncertain
  response freezes that name and stops subsequent names, never retries or
  cleans up automatically.

The three proposed names are tied to the exact static metadata-only plan:
`djc-watch-machine-authority`, `djc-watch-machine-broker` and
`djc-watch-machine-edge`. Existing Relay/D1/DO, Access, secrets, routes,
Workers, staging or deployment versions, and all provider egress remain
out of scope. [Create Worker](https://developers.cloudflare.com/api/workers/methods/create/)
documents Workers Scripts Write or Workers Admin, not a names-only
provider grant. Before any token request, review and land the canonical
guarded consumer, verify its protected environment, exclusive account
custody and durable journal, and prove that its provider adapter cannot
perform anything other than exact empty metadata creation for this tuple.
Only then may its owner separately approve a short-lived single-account
Workers Scripts Write credential, restricted further in the narrower
consumer and stored/revoked through approved private custody. No Wrangler,
broader incumbent credentials or expired local OAuth substitutes. The
read-only production environment must independently qualify the narrower
read token and exact account/anchor pins before the metadata review runs.

Offline fixture command:

```sh
cd deployment/watch-lifecycle
python3 -m unittest -v test_verify_empty_worker_reservation test_reserve_private_worker_names
```

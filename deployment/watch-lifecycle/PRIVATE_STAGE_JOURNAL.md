# Private Watch version-staging journal

This is a reviewable implementation of the one-use transaction record, not a
Cloudflare transport, permission grant, or a release. The protected runner
must supply a separately authenticated immutable storage namespace supporting
a single linearizable append-if-current transaction and exact readback.
At the storage boundary the transaction must simultaneously check current
epoch, expected immutable predecessor bytes (reservation → effect → confirmation)
and slot absence, then commit the immutable append. A caller-side epoch read
followed by a separate insert is insufficient.
It must preserve records across runners and epoch changes. No local or
in-memory storage may be mounted in production.

1. Reserve the exact approved operation before any write, and independently
   recheck the closed resource pointers after reservation.
2. With the same live runner and still-current authority, burn the effect slot
   once before the privately scoped publisher runs. Stage checks the same
   externally observed closed state again after the burn. The publisher must
   still independently verify the consumed exact slot and the live provider
   exclusivity/fence before any send. A stale, failed, or lost
   response cannot be retried using either a new runner or a changed epoch.
3. Record only the independent readback of the exact retained version set.
   Nothing in the journal activates a version, changes DNS or Access, or calls
   Apple. Recovery after uncertainty is status-only.

The publisher additionally needs exclusive protected custody and a separate
Cloudflare principal. The administrator must select **Specified Workers** and
grant Editor only on the already-reserved authority and broker. Do not select
**Entire Account**, attach zone permissions, or grant access to the edge or
public Relay. The independent reader must not share the writer credential;
use separately scoped Content Read-only for byte evidence. An Access Service
Auth policy for the exact Watch ingress and its separate broker identity is a
distinct later activation prerequisite. Do not reuse HA-dev identities.

- [Cloudflare account-token scopes](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/)
- [Cloudflare Worker roles](https://developers.cloudflare.com/workers/authorization/workers/)
- [Version staging without deployment](https://developers.cloudflare.com/workers/versions-and-deployments/)

From this directory, run `python3 -m unittest -v test_private_stage_journal
test_private_stage_journal_sqlite test_stage_watch_machine_private`. The SQLite
fixture exercises real concurrent connections, persistence on reopen, exact
predecessor bytes and epoch rollover inside the append, including a lost
post-commit acknowledgement. It is local qualification only, not a production
store, restoration authority or provider custody.

## Hosted store is deliberately absent

The [version-create API](https://developers.cloudflare.com/api/workers/versions/methods/create/)
documents `deploy=false` for one Worker ID, not a transaction that atomically
compares both Workers’ live deployment pointers, reserves an idempotency key and
uploads both versions. The journal cannot change that; an independently
authenticated and exclusive provider-side fence is still mandatory.

A SQLite-backed Durable Object can implement the atomic append with
[transactionSync](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#transactions),
but Cloudflare also documents point-in-time recovery. A newly provisioned
or restored Object cannot by itself prove it still remembers every spent slot.
The hosted implementation needs a pre-authorized stable namespace, independent
monotonic epoch and non-rollback spend/high-watermark witness outside the
same restoration domain, with explicit denial if recovery is uncertain.
No existing protected route supplies that dependency. Do not mount this
fixture, reuse an ordinary Relay/HA data store, or treat a version-write
credential as that proof.

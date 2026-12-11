# Private Watch version-staging journal

This is a reviewable implementation of the one-use transaction record, not a
Cloudflare transport, permission grant, or a release. The protected runner
must supply a separately authenticated immutable storage namespace supporting
linearizable insert-if-absent, exact readback, and a verified current epoch.
It must preserve records across runners and epoch changes. No local or
in-memory storage may be mounted in production.

1. Reserve the exact approved operation before any write, and independently
   recheck the closed resource pointers after reservation.
2. With the same live runner and still-current authority, burn the effect slot
   once before the privately scoped publisher runs. A stale, failed, or lost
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
test_stage_watch_machine_private`. The test store only exercises the protocol;
it is not equivalent to real provider custody.

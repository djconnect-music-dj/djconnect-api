# Closed Watch preference Worker assemblies

These two configurations package the existing signed Watch Moment preference
transport without publishing a hostname, access policy, credential, pairing
or schema. The Core protocol is the exact current receiver, incarnation, epoch,
key fingerprint, preference revision and signed original from Core #1439.
It remains independent of ordinary Watch Ask DJ alerts, the phone's push
registration, and the Watch WidgetKit token. A Moment preference does not
grant a Smart Stack update or access to a track snapshot.

An approved deployment must bind both of the following roles.

| Role | Reviewed source | Required protected inputs |
| --- | --- | --- |
| Dedicated ingress | `src/watch-lifecycle/ha-dev-worker.ts` | Exact DNS and TLS for `https://watch-ha-dev.djconnect.dev/v1/watch/preference`, Cloudflare Access service issuer and audience, independently enrolled exact HA installation, Access client ID and generation, at most 30 seconds assertion age, and `WATCH_PRIVATE_PREFERENCE` to the named owner bridge entry. |
| Named owner bridge | `src/watch-lifecycle/private-entrypoint.ts`, export `WatchPrivatePreference` | Same lifecycle audience and separately provisioned `WATCH_PAIRING_AUTHORITY` and `WATCH_PREFERENCE_ACTOR` for current per-Watch pairing and durable restore state. The resolver returns only an exact current tuple. The stable owner checks that same tuple and credential generation at each boundary and owns the write. |

The ingress code authenticates the Access machine assertion and preserves
the exact original signed intent. The owner bridge calls the separately
admitted pairing resolver, compares the full scope and dispatches to the stable
owner derived from the exact installation and Watch receiver. The owner
must use independent state with the serving lifecycle database. The test
fixture in `qualification/watch-moment/private-binding` and its D1 schema
are qualification-only. They never supply runtime authority.

Use Wrangler's local dry run for each configuration. A separate protected
manifest must select exact target workers, eligible serving schema and
authority bindings before an actual release. Route attachment and Access
approval are separate from this source packaging. The named owner bridge
always rejects direct HTTP.

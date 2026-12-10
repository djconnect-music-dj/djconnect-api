# Watch reservation custody review only

The reservation workflow runs on hosted Ubuntu in the reviewed tree. Neither
it nor the existing Mac product/build runner is an approved Watch production
writer. This module is deliberately unmounted. It grants no GitHub, Cloudflare
or APNs authority. A journal fixture, another CI green check or a successful
read-only dry run is not an issuer.

**Authenticated lease.** A designated, fixed protected runner must
independently bind repository ID 1275206655, protected main SHA, exact workflow
blob/path, current run/attempt and successful approval of job environment
`watch-machine-production`, exact current protected Core manifest and intent,
original dry-run immutable receipt, the closed plan, account fingerprint, and an
approved stable runner principal and storage epoch. Public environment strings,
self-hosted labels, workflow inputs and job concurrency are not authority.
Authenticate those claims under the existing protected owner/reviewer policy,
then mint a short-lived admitted lease; do not extend an expired approval.

**Before effect.** The private journal directory must be pre-provisioned on
protected, local, non-replicated durable storage; `epoch` is separate and
explicitly approved, not auto-created. Each fixed account+plan+name slot is
independent of a re-run, approval or new epoch. It is created with O_EXCL and
fsynced (file and parent). Validate platform persistence and prohibit silent
runner failover. Then atomically burn the same slot in a separately restored
append-only authority and read back the exact receipt. Local-only or remote-only
burn, ambiguous write/read, restore, failed fsync, stale authority or lease
expiry permits no send. Restart may reconcile by independent reads only; it
cannot adopt an uncertain slot. A confirmed provider ID belongs in the existing
independent `confirm_once` ledger, not inferred from absence or HTTP 200.

**Provider writer boundary.** Call the existing reservation coordinator's
`mark_attempt_once` via this journal. The actual metadata POST adapter's
`Claim` first calls `authorize_writer_claim`; a positive Boolean only authorizes
the independently held, exact scoped lease broker to return its current
`WriteGrant`. This module never acquires or holds a token. The issuer binds
that same approval digest and expiry, revalidates the separate writer principal
and refuses if the account is shared. Wrap the actual writer's existing
`verify_current` with `verify_live_custody` so post-handshake/final checks
re-evaluate protected scope. Ambiguous Cloudflare outcomes burn the slot,
stop later names, and never retry; recovery is read-only. No upload/version,
route/DNS/Access edit, deployment, activation or provider egress here.

**Route/read authority.** Use independent authenticated complete account
inventory, not just one Worker GET: complete paginated account zone inventory
verified against the approved account, account custom domains, every account
zone's Worker routes and DNS as applicable, effective Access mapping and
subdomain/preview flags. Already reserved resources independently read back by
name and immutable ID. A restricted token returning only its subset is not
proof that other zones are absent. An independent administrator custody policy
must authorize the one writer and exclude competing route writers for the
lease; read APIs have no provider CAS. Accept only a bounded fresh observation
(max 5 s here) from that trusted reader plus a current exclusive custody lease,
immediately before and after the allowed metadata-only request. An
inaccessible zone, incomplete page, uncertain sole-writer posture, forbidden
scope, mismatch or provider status is not closure. Do not equate transport
freshness with provider atomicity.

**Existing and missing authority.** Verified protected Final workflow
`48505427839` ran the canonical “Publish append-only durable qualification
evidence” step for source (6f6); its audience and tag policy are release
qualification, not a reservation slot; it executes after source reconciliation,
not before a provider send. The existing reservation review output is a 7-day
artifact; Actions run concurrency and artifacts are not durable create-once
storage across expired objects, takeovers or restores. No existing Watch
issuer/slot namespace is implemented or authorized. The smallest owner decision
is to bind one existing approved protected runner principal to this exact
Watch workflow and authorize a distinct Watch one-use namespace using the
already protected append-only evidence publisher only if its governing policy
can enforce atomic create, no update/delete and a separate restoration domain.
Otherwise use a separately authorized existing transactional custody service;
do not add generic Contents-write or borrow another workflow's credentials.
Independently authorize route reader/exclusivity and the exact expiry-restricted
metadata writer. Until then this is source-only and no effect is possible.

Local tests use actual temporary filesystem O_EXCL/fsync and an explicitly
synthetic external witness; no hosted workflow, providers or credentials.

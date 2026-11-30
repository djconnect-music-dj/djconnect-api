# Private DJ Moment Workers

These packages host the existing named Moment RPCs. The public API uses
`MOMENT_CORE_AUTHORITY` to reach `AppMomentCoreAuthority`. The authority imports
the existing production D1 binding and calls `AppMomentCallbackSigner` on a second
private Worker. Both Workers reject default HTTP and have no public routes,
preview URLs or workers.dev endpoints. The signer has a single required
secret and no database binding.

With repository dependencies installed, run
`node scripts/package_moment_private_services.mjs /absolute/new/output`. This
uses Wrangler's local dry-run to build both Workers and records their byte
digests and the API service binding digest. The outputs comprise no credentials
and dry-run does not create or update Workers. A release must bind an approved
artifact to the exact source revision before installing it.

Production sequencing:

1. Apply and verify the approved D1 schema on the existing production API.
2. Through protected Cloudflare custody, provision the signer with
   `MOMENT_CALLBACK_SIGNING_ASSIGNMENTS`. Each entry is constrained to the
   actual authorized installation, callback origin, audience, generation and
   expiration. The signer private keys stay in that Worker's secret. HA/Core
   must independently trust each matching callback public key and retain its
   separate origin-producer private key.
3. Install the approved signer package, then the authority package. Verify the
   exact account, names, named entrypoints, no public URLs or routes, and
   bindings on both Workers.
4. Promote `api-binding.json` into the protected production API Wrangler
   configuration and release that source. Configuring the binding outside
   the release would allow the next deployment to remove it.
5. Enroll the actual authority tuple for the HA/Core installation and prove a
   permitted genuine Moment reaches the opted-in device and resolves its
   original on tap. Check withdrawal and fail-closed behavior separately.

The packages do not create signer assignments, enroll a producer, or authorize
a device. Keep the public API binding absent until the installed private services
and independent authority evidence are verified.

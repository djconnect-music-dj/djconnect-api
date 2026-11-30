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

## Protected release and enrollment

The `Private DJ Moment Worker artifact` workflow packages a successful
`Validate` push on canonical API main. Its evidence ties the tarball digest,
the artifact ID, and the validation run to the source SHA. The package includes
the exact service and configuration SHA-256 digests and source SHA. Use those
values for the separate Core-approved deployment record. The public API
artifact and deployment workflow are separate.

Before scheduling a protected private release, the production operator must
establish these inputs:

- A dedicated deployment identity with write access to the two named Workers
  in the verified Cloudflare account, and a protected Core release record
  approving the private artifact, account and both Worker names.
- An independently confirmed active HA-dev ConfigEntry, its active DJConnect
  install credential ID and installation ID, and its canonical HTTPS callback
  endpoint on that original HA installation. Bind the actual audience,
  generation and expiry to those identifiers in the protected assignment.
- A distinct P-256 key in each service's custody. HA/Core generates and keeps
  its producer private key in its protected local startup assignment. The
  Cloudflare signer keeps its callback private key in its own Worker secret.
  Each side publishes only the matching public SPKI and fingerprint for
  reciprocal verification. Keep secrets out of GitHub artifacts and workflow
  output. Neither Apple registration nor a bare install credential approves an
  assignment.
- A protected D1 enrollment operation that verifies the exact credential and
  installation are still linked and enabled before writing to
  `app_moment_producers`. Install and verify each private service before
  enabling the public API service binding. A revoked or mismatched assignment
  must continue to fail closed.

The artifact workflow has no Cloudflare credential and performs no deployment
or enrollment. Store-side key installation and readback belong to the
separate protected release and enrollment authority.

For the first signer release, include its required secret with the approved
Worker bytes using Wrangler's `--secrets-file` option. The protected signer
operator prepares the JSON inside its own custody boundary and hands it
directly to the authorized release operation. That file must contain only
the signer's required secret. No temporary public Worker or placeholder
assignment is needed. On rotation, compare the prior approved signer and
producer generation before publishing the new version and keep the operation
in the same protected lane.

[Cloudflare Worker secrets documentation](https://developers.cloudflare.com/workers/configuration/secrets/#upload-secrets-alongside-code)

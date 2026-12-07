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

### Prepare an initial producer row in operator custody

The existing authenticated installation resolver at
`POST /v1/push/native/installation/resolve` accepts only `{"contract_version":1}`
and the calling installation's normal bearer. Use it from the owning Core
runtime with the current paired device and profile. Keep the bearer and
credential response in that runtime. Adopt only the returned active credential
whose installation equals the live local transport. The resolver identifies
the installation and supplies no producer approval.

The operator pairs that resolved credential and its existing Core entry with
the callback signer ID, source SHA, private artifact digest, verified HTTPS
callback, audience, generation, expiry and two public P-256 SPKIs. Use
`enrollmentTranscript(intent)` from
`deployment/moments/prepare-producer-enrollment.mjs` to produce the exact
domain-separated bytes. The independent Core and signer operators each sign
those bytes within their own custody and exchange only their public keys and
signatures. Each proof is the 64-byte IEEE P1363 ECDSA SHA-256 signature,
encoded as unpadded base64url.

The input proposal is `{"intent":…,"core_proof":…,"callback_proof":…}`.
The intent fields are enforced by `enrollmentTranscript`. The existing
protected release decision must approve the intent's transcript SHA-256
independently of the two proofs. Take that digest from the approved record.
Within the protected operator process, run
`node deployment/moments/prepare-producer-enrollment.mjs /absolute/proposal.json APPROVED_DIGEST /absolute/prepared.json`.
The mode-0600 output is a D1 statement with separate parameters. Keep it in
operator custody. Read the resulting row count through the approved registry
operation after applying the exact statement. Success returns one row. The
statement checks the credential is still active for the same installation at
write time and rejects expiry or an already enrolled credential or generation.
Rotation or retirement uses its own protected operation.

This preparation script performs no network operation and holds no private
keys. A local proposal, its two proofs and a prepared file alone supply no
permission to deploy or apply it.

### Prepare each key and assignment inside its own custody

Use `deployment/moments/operator-custody.mjs` only inside the two designated
operator stores. The tool requires a real absolute, owner-only directory
(mode 0700) outside the checkout. Each store owns one role and one key.
Private artifacts are exclusive files checked for owner, type and mode
before use. A rerun requires a new authorized store or rotation procedure.

1. Each operator runs `node deployment/moments/operator-custody.mjs create ROLE STORE`
   with their own `core` or `callback` role. The tool emits the public SPKI
   and its fingerprint. It retains the P-256 key in that operator's store.
2. After choosing the exact mini-only approved intent, give each operator
   the same `enrollment-intent.json` and digest. Both operators independently
   run `node deployment/moments/operator-custody.mjs prove ROLE STORE DIGEST`
   and return their public proof. Preserve the approved intent and use the
   two proofs to construct `enrollment-proposal.json`.
3. Give both stores the proposal. Core also places the 64-character hex
   SHA-256 of its just-resolved active credential in the file
   `core-credential-fingerprint` inside its own store. The tool needs only
   that derived value and this value stays with Core. Use mode 0600 for all
   files supplied to a store.
4. Each operator runs `node deployment/moments/operator-custody.mjs prepare ROLE STORE DIGEST`.
   The tool verifies both proofs and writes one role-local mode-0600 file.
   Core receives `ha-producers.json` in the format accepted by
   `DJCONNECT_APP_MOMENT_PRODUCERS_FILE`. The callback signer receives
   `wrangler-secrets.json` in the format accepted by the exact Worker
   release's `--secrets-file` step. Deploy those files only within their
   approved separate service operations.

These commands perform local staging. They do not select a real device,
rotate a credential, register a producer, or change any running service.

### Stage the callback key in the protected signer environment

The separately designated callback signer operator can use their existing
GitHub admin login from their own host and owner-only signer store:

`node deployment/moments/stage-callback-operator-secret.mjs /absolute/signer-store API_SOURCE_SHA PRIVATE_ARTIFACT_ID`

The initial operation verifies the package and protected environment, refuses
an existing remote key or existing local preparation, and passes the one
role-local key directly to GitHub's encrypted environment secret
`MOMENT_CALLBACK_OPERATOR_KEY`. Ensure there is one designated writer for
that initial secret. Only the public key, fingerprint, and package identifiers
are printed. The key stays in the signer operator store and the existing
protected environment. A separate GitHub secret-writer credential is unnecessary.

For proof, hand the approved original intent directly to signer custody as
the protected environment secret `MOMENT_CALLBACK_ENROLLMENT_INTENT`. Dispatch
`Stage private Moment callback signer custody` with the original package and
the exact canonical Core manifest. The job emits only the public proof and
checks approval expiry, key and transcript scope. Combine that proof with the
independent Core proof before the protected deploy.

### Initial protected Worker deployment

The standalone `Deploy private DJ Moment Workers` workflow accepts an
artifact ID and the exact current canonical Core commit. It requires the
Core release record `docs/release/MOMENT_PRIVATE_WORKERS_OPERATIONAL_MANIFEST.json`
to contain the following protected decision:

- `schema_version` 1 and `kind` `djconnect_moment_private_worker_initial_deployment`.
- `approval.state` `APPROVED`, `approval.transcript_sha256` matching the
  custody-approved producer transcript, and future `approval.expires_at_ms`.
- `source.repository`, `source.sha`, `source.artifact_id`,
  `source.artifact_sha256` and `source.artifact_workflow_run` matching the
  protected API artifact.
- `provider.account_id` for the approved Cloudflare account and
  `provider.workers` with signer first, then Core authority.

The `moment-private-workers-production` environment requires a reviewer
and the protected main branch. Its Cloudflare custodian supplies the
account-scoped `MOMENT_PRIVATE_CLOUDFLARE_API_TOKEN` and
`MOMENT_PRIVATE_APPROVED_PROPOSAL` (the exact two-proof proposal). The signer
can use one of the two existing custody formats, either
`MOMENT_CALLBACK_OPERATOR_KEY` staged above or
`MOMENT_CALLBACK_SIGNING_ASSIGNMENTS` supplied by the approved signer
operator. With the role key, the protected job derives the exact assignment
and deletes its local copy after the deploy step.
The HA private key remains in its own Core custody. Archive verification
requires both private configurations and exact source-bound bytes before
either Cloudflare operation. The signer step verifies that the supplied
key matches the approved public key and scope.

This workflow only admits initial installation. It checks both names are
currently absent, installs the signer and then the authority, and verifies
each resulting active provider version. If installation is interrupted
after creating either Worker, preserve its readback and resolve that
existing version under protected recovery before another attempt. Producer
registry writes, HA assignment installation and API binding activation
remain separately protected. The workflow does not run those operations.


### Execute the separately approved initial registry operation

A successful initial private Worker deployment publishes its source, manifest
and approved transcript digests and both verified active Worker version
identifiers. It publishes no installation or cryptographic assignment details.

The protected Core manifest can separately approve this first enrollment in
`producer_registry` with `state: APPROVED`, `action: enroll_initial`, the
`database_id` from the exact authority package, `private_deployment_run`,
and `private_deployment_core_sha`. The last two select the original protected
initial deployment and its exact Core manifest. The current manifest still
binds the exact same package and original approved transcript. The actual
signer and Core assignment in their respective custody remain prerequisites.

Use the dedicated protected `moment-producer-registry-production` environment
with a repository reviewer, protected main and separately scoped Cloudflare D1
write credentials under `MOMENT_PRODUCER_D1_API_TOKEN`. The operator supplies
the exact two-proof proposal under `MOMENT_PRIVATE_APPROVED_PROPOSAL` through
that environment. Dispatch `Enroll approved initial private Moment producer`
with the current canonical Core manifest and original private deployment run.

The operation verifies the source package and protected receipt, then
executes the existing one parameterized initial producer insert and an exact
active-instance readback. It emits only the scope-free success count. A
failure after the insert is uncertain and requires protected readback before
retrying. There is no arbitrary SQL input, rotation or API binding activation.

### Rotate the callback origin of the installed iPad mini producer

Use `Rotate the approved private Moment callback origin` for the move to
`https://ha-dev.djconnect.dev`. The scope is the same deployed installation,
credential, signer, keys, audience and expiry. The proposed origin advances
one generation. The original Core and callback operators sign the separate
origin-rotation transcript in their own custody. The protected Core manifest
`docs/release/MOMENT_PRIVATE_WORKERS_ORIGIN_ROTATION_MANIFEST.json` binds that
transcript, the original enrollment digest, the existing private package and
the exact previously deployed signer and authority versions.

Core supplies the generation successor intent and its Core custody proof in
`MOMENT_ORIGIN_ROTATION_REQUEST` through each protected environment. Keep the
initial producer proposal in its existing secret. The signer job verifies the
original package, proof and current Worker versions. It stages both origins on
the existing callback signer so the original generation remains serviceable
until the registry transition. The authority Worker version stays pinned.

The separately protected registry job needs that signer's exact deployment
receipt and its counter-signature. A conditional update changes only the
active original row. It checks the original row, active installation
credential, database clock and competing generation in the write statement,
then reads back the new generation. A failed or uncertain run requires
independent provider readback before another protected invocation. The
protected HA owner installs the verified generation successor after the
registry receipt is available. The runtime can adopt the new assignment via
its existing reload. Test an actual new proactive Moment after both services
report the new generation.

### Upgrade the deployed Moment authority

The protected `Upgrade private DJ Moment authority` workflow consumes the
source-bound private artifact and the canonical Core record at
`docs/release/MOMENT_PRIVATE_AUTHORITY_UPGRADE_MANIFEST.json`. The record
selects the exact active authority and callback-signer versions, the new API
source and artifact, and a time-limited approval. The workflow checks both
active versions before upload, deploys the authority Worker, and reads back
its new version together with the existing signer version. The current
signer key and producer registry are outside this workflow's custody.

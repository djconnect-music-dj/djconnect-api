# Closed combined Relay publishing gate

The exact protected builder can publish one inventory candidate
(`integrated-relay-production-<SHA>-<attempt>`, one
`integrated-relay-release.tar.gz` member), but only after its launcher
receives a digest-bound independent no-egress proof. Without a selector it
prints `CLOSED_JOINT_QUALIFICATION_NOT_BOUND` and no bundle is made. Invalid,
stale, drifted, partial or unreadable qualification is an error. The existing
compile-only measurement is neither an input to proof nor a bundle.

## Next separately reviewed input (not provided by this change)

1. Land a protected Core workflow **qualify-relay-integrated-closed.yml**
   with reviewed offline Workerd/D1 proof logic, not a workflow that builds
   an assertion JSON from supplied digests. It must fetch the exact immutable
   protected Relay commit/tree and successful Final run/attempt, install locked
   dependencies, then independently compile the same four module byte streams.
   In the exact compiled runtime, prove all five channels, seven Watch
   operations, two distinct isolated HA/pair scopes, seven negative cases,
   and no real provider/network attempts. Test signing, authorities, and
   provider behavior in the isolated harness; record the measurement, not a
   physical or production claim. Use no runtime provider credentials.
2. That one Core job must be named **Qualify exact combined Relay offline**
   on protected main, `workflow_dispatch` first attempt recommended. The
   successful steps and exact artifact/JSON names are defined in
   `publish_integrated_closed.py`. Publish a single allowlisted redacted
   JSON to its immutable artifact. It must identify exact Relay source/tree,
   Final run/attempt, SHA-256 of lock bytes, and per-module SHA-256, with
   independent observed outcomes in the required closed proof schema.
3. Review the exact real successful protected proof (run/attempt, workflow
   blob and artifact ID+ZIP+member SHA-256) in Core, and commit its stamped
   short-lived selector, `<core>/docs/release/watch-machine-production/
   INTEGRATED_RELAY_JOINT_QUALIFICATION.json`. This is a separate
   qualification-only review, not a signed deployment approval. The selector
   pins one exact Relay source/tree and Final result and the exact trusted
   Core proof artifact. No sample positive/proof is installed. Never use an
   artifact originating from the Relay integrated builder or from a combined
   package as the independent proof. The independent job originates in Core
   before the package exists and does not rely on the builder attempt number.
4. Re-run the exact protected Relay integrated builder's qualified workflow
   run after the selector lands (the original run's event remains
   `workflow_run`; no manual-dispatch override). The resulting *new* builder
   attempt must still be on protected current Relay main. Read back the live
   successful exact builder, real immutable archive ID plus ZIP/tar hashes,
   then bind them separately through the normal protected Core operational
   manifest. Do not copy a previous attempt artifact or retag an ordinary
   API / Watch first-deploy archive.

No runtime switch, production secret, Cloudflare route, provider attempt,
writer lease, namespace or activation is added here. The consumer requires
additional approvals and production custody; this patch only narrows when
the closed deterministic artifact can be published.

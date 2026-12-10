# Exact packaged Relay loopback smoke

This is a local executable rehearsal, not cloud configuration. It verifies
the sealed integrated preparation archive, loads the four exact compiled
modules into one loopback-bound Workerd, and restores signed package migration
bytes into ephemeral local D1. No credential/Cloudflare environment values are
forwarded to Node. There is one public-facing-in-this-process listener, bound
only to 127.0.0.1, with a tiny endpoint allowlist, no cookies/bearer/Access
headers and a bounded request body. Other Watch Workers and named RPC have
only local service bindings. All Workerd outbound requests are intercepted
with 503; an internal reserved non-resolving host self-test checks the deny
hook without provider traffic. No APNs credentials or recipient registrations
are synthesized.

Run the bounded smoke on existing reviewed toolchain and exact package bytes:

```sh
python3 deployment/watch-lifecycle/stage-packaged-relay.py \
  --archive /absolute/path/prepared-relay-deny-only.tar.gz \
  --sha256 <verified archive SHA256> \
  --toolchain-root /absolute/path/to/exact-Relay-tree \
  --node "$(command -v node)" --probe
```

Without `--probe`, it holds the same loopback listener until interrupted;
D1/DO state is discarded after stop. The packaged Watch modules expose helper
constants/functions alongside real handler/classes. Workerd rejects such
constants as raw first-entry exports; the staging adapter re-exports only
the default handler and needed actor/RPC classes while importing the original
packaged bytes unchanged. The separate active production assembly is neither
emitted nor claimed. No authenticated Watch or catalogue publisher is
mounted. Successful smoke means genuine packaged health, fail-closed
endpoints, shared isolated ledger and zero provider attempts. It does not
replace the source-only 257 cases or an authentic protected no-egress canary.

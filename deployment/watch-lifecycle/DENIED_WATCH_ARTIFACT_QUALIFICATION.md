# Local deny-only first bootstrap runtime evidence

Call qualify_selected(raw, pins, toolchain_root=...) after authenticated
source selection in future approved CI. Runtime proof does not read GitHub
or authenticate caller-supplied pins, nor does it claim provider state,
Cloudflare class namespace IDs, actual Apple/APNs, or approval. Run only on
exact trusted protected-repository-produced inputs. No cloud shell or provider
credential is part of the tool.

For each of the two exact immutable tar modules, this starts an independent
unwrapped Worker with no D1, DO, bindings, services, queues, schedules or
secrets, and an isolated helper imports the named class and checks that it
really derives from Workerd's DurableObject class. This verifies class export
compatibility only, not a deployed SQLite namespace. Each exact default
handler must deny seven requests with 404 and no body. A separate .invalid
self-test must get the loopback egress trap, while the actual module attempt
counter stays zero. Any egress attempt or invalid class fails without emitting
a proof. It starts only a local loopback port and discards all local state.
Runner stderr is discarded and only the fixed shape and independently checked
byte hashes pass the sanitized output filter.

Test-only inputs are genuine saved original private GitHub ZIP and a distinct
modeled successor generated from synthetic sources; neither can certify
current production. Test:
DJC_BOOTSTRAP_LOCAL_TOOLCHAIN=/path/to/locked/repo DJC_OFFICIAL_BOOTSTRAP_TEST_ZIP=/path/to/saved/official.zip python3 -m unittest -v test_qualify_denied_watch_artifact

Before future real use, the accepted output's exact SHA256 still needs to
be retained with independently authenticated hosted provenance of the
tested source, workflow, archive, exact Core selector and operator approval.
The protected deployment job remains unavailable and unchanged.

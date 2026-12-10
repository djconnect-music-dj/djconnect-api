"""Fresh combined compiler -> immutable closed bundle for protected inventory.

No CLI opts into trust: the protected compiler's authenticated verification
port must be injected by its reviewed launcher. Historical component packages
and the loopback preparation artifact are not legal inputs.
"""
from gzip import GzipFile
from io import BytesIO
from tarfile import TarInfo, open as tar_open

from consume_watch_machine_production import (
    ARTIFACT_MEMBER, BUILDER, CHANNELS, COMMIT, DECIMAL, DIGEST,
    INTEGRATED_EVIDENCE_MEMBER, INTEGRATED_RUNTIME_MEMBERS, MAX_BUNDLE,
    RELAY_ID, canonical, check_integrated_artifact, digest, fields,
    is_match, need,
)

BINDINGS = "integrated-bindings.json"
COMPILED = INTEGRATED_RUNTIME_MEMBERS - {BINDINGS}
CLOSED_BINDINGS = {
    "schema_version": 1,
    "kind": "combined_relay_closed_bindings_v1",
    "activation_allowed": False,
    "routes": [],
    "public_fallback": False,
    "provider_egress": False,
    "required_workloads": ["api", "catalog_writer", "watch_authority", "watch_broker", "watch_edge"],
}
COORDINATES = ("source_sha", "final_run_id", "final_run_attempt", "builder_run_id", "builder_run_attempt")


def package_closed(*, coordinates, compiled, verify_build=None):
    """Return upload name, member name, bytes. Never uploads or activates.

    The verifier must independently authenticate a fresh compilation record,
    compare its locked toolchain, exact source and tree, Final and current
    builder run/attempt, zero-egress joint qualification and per-module digests
    against a protected launcher (not caller claims or component artifact
    metadata). It returns the scoped authenticated record or denies. This
    module makes that record non-replayable across changing inputs; it is not
    the origin trust service and never reads an operator-supplied receipt.
    """
    fields(coordinates, " ".join(COORDINATES), "fresh_builder_coordinates")
    need(is_match(COMMIT, coordinates["source_sha"]) and
         all(is_match(DECIMAL, coordinates[k]) for k in COORDINATES[1:]) and
         coordinates["builder_run_id"] != coordinates["final_run_id"], "fresh_builder_coordinates")
    need(type(compiled) is dict and compiled.keys() == COMPILED and
         all(type(x) is bytes and 0 < len(x) <= MAX_BUNDLE for x in compiled.values()) and
         sum(map(len, compiled.values())) < MAX_BUNDLE - 16384, "fresh_builder_modules")
    modules = dict(compiled)
    expected_digests = {key: digest(value) for key, value in modules.items()}
    need(callable(verify_build), "fresh_builder_authority_unbound")
    record = verify_build(dict(coordinates), dict(expected_digests))
    fields(record, "kind repository_id workflow_path source_tree toolchain_sha256 joint_evidence_sha256 "
           "provider_attempts module_sha256 " + " ".join(COORDINATES), "fresh_builder_record")
    need(record["kind"] == "verified_fresh_integrated_compile_v1" and
         type(record["repository_id"]) is int and record["repository_id"] == RELAY_ID and
         record["workflow_path"] == BUILDER and is_match(COMMIT, record["source_tree"]) and
         is_match(DIGEST, record["toolchain_sha256"]) and is_match(DIGEST, record["joint_evidence_sha256"]) and
         type(record["provider_attempts"]) is int and record["provider_attempts"] == 0 and
         all(record[k] == coordinates[k] for k in COORDINATES) and
         record["module_sha256"] == expected_digests, "fresh_builder_record_mismatch")
    modules[BINDINGS] = canonical(CLOSED_BINDINGS)
    modules[INTEGRATED_EVIDENCE_MEMBER] = canonical({
        "schema_version": 1,
        "kind": "combined_relay_protected_production_candidate_v1",
        "release_scope": "ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE",
        "channels": CHANNELS,
        **coordinates,
        "activation_allowed": False,
        "member_sha256": {key: digest(value) for key, value in modules.items()},
    })
    output = BytesIO()
    with GzipFile(fileobj=output, mode="wb", mtime=0, filename="") as zipped:
        with tar_open(fileobj=zipped, mode="w") as archive:
            for name in sorted(modules):
                item = TarInfo(name)
                item.size = len(modules[name])
                item.mode = 0o644
                archive.addfile(item, BytesIO(modules[name]))
    result = output.getvalue()
    need(len(result) <= MAX_BUNDLE, "fresh_builder_package_limit")
    check_integrated_artifact(result, coordinates)
    return (f"integrated-relay-production-{coordinates['source_sha']}-{coordinates['builder_run_attempt']}",
            ARTIFACT_MEMBER, result)

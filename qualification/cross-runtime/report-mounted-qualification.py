"""Write a local-only, bounded result from Vitest assertions, not a release attestation."""
import argparse
import json
import re
from collections import Counter
from pathlib import Path

CASES = {
    "activity": {"dispatches the exact signed live playback vector emitted by mounted Python Core": "live_activity"},
    "watch": {"durable Watch proof and exact same-owner dispatch: shared-runtime-core": "native_watch_moments"},
    "ask": {"joint-offline: Core private Ask DJ locator reaches the selected Relay fixture": "ask_dj_ios"},
    "widget": {"joint-offline: Core WidgetKit reload reaches the selected Relay widget fixture": "widgetkit_surface"},
    "ordinary-alert-wire": {
        "joint-offline: Relay verifies actual Core macOS Ask DJ wire": "ordinary_mac_ask_wire",
        "joint-offline: Relay verifies actual Core ios Moments wire": "ordinary_ios_moments_wire",
        "joint-offline: Relay verifies actual Core macos Moments wire": "ordinary_mac_moments_wire",
    },
    "native-widget": {
        f"uses actual native first-key, protected project role and final Widget APNs fence ({platform})":
        "smart_stack_watchos" if platform == "watchos" else f"widgetkit_{platform}"
        for platform in ("ios", "ipados", "macos", "watchos")
    },
}


def read_reports(scratch: Path):
    results = {}
    for group, expected in CASES.items():
        path = scratch / f"{group}.test-result.json"
        if path.stat().st_size > 1_000_000:
            raise ValueError(f"{group}: report exceeds limit")
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("success") is not True:
            raise ValueError(f"{group}: runner did not pass")
        assertions = [record for suite in document["testResults"] for record in suite["assertionResults"]]
        passed = Counter(record["title"] for record in assertions if record["status"] == "passed")
        # A filter matching no tests, a renamed case, or a duplicate passing case is not evidence.
        if passed != Counter(expected.keys()):
            raise ValueError(f"{group}: observed passing cases did not match the reviewed matrix")
        if any(record["status"] in {"failed", "todo"} for record in assertions):
            raise ValueError(f"{group}: failed or unfinished case")
        results.update({name: "passed" for name in expected.values()})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--core", required=True)
    parser.add_argument("--relay-tree", required=True)
    args = parser.parse_args()
    if not all(re.fullmatch(r"[a-f0-9]{40}", value) for value in (args.core, args.relay_tree)):
        parser.error("full immutable source identifiers required")
    report = {
        "schema_version": 1,
        "kind": "local_core_relay_fixture_diagnostic_v1",
        "core_source_sha": args.core,
        "relay_source_tree": args.relay_tree,
        "results": read_reports(args.scratch),
        "production_eligible": False,
        "activation_allowed": False,
    }
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(report, file, sort_keys=True, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()

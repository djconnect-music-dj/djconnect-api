"""Save only the bounded synthetic APNs body and route, not fixture enrollment proofs."""
import json
import pathlib
import sys

logs, output = map(pathlib.Path, sys.argv[1:])
for name in ("activity", "watch"):
    lines = (logs / f"{name}.log").read_text(encoding="utf-8").splitlines()
    for kind in ("APNS", "ROUTE"):
        prefix = f"DJC_CAPTURE_{name.upper()}_{kind}="
        values = [line[len(prefix):] for line in lines if line.startswith(prefix)]
        if len(values) != 1 or not 0 < len(values[0].encode()) <= 4096:
            raise ValueError("invalid synthetic provider capture")
        body = json.loads(values[0])
        if not isinstance(body, dict) or "authorization" in values[0] or "apns_token" in values[0]:
            raise ValueError("unsafe synthetic provider capture")
        if kind == "APNS" and "aps" not in body:
            raise ValueError("missing synthetic APS")
        # Keep the exact JSON bytes intercepted by the mock, not a re-encoding.
        (output / f"intercepted-{name}-{kind.lower()}.json").write_text(values[0], encoding="utf-8")

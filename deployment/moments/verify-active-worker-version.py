"""Verify the most recent sole active Cloudflare Worker deployment from Wrangler JSON."""

from datetime import datetime
import json
import re
import sys


MAX_BYTES = 262_144
VERSION_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


def require(condition):
    if not condition:
        raise ValueError("Invalid worker version readback")


def timestamp(deployment):
    require(isinstance(deployment, dict) and isinstance(deployment.get("created_on"), str))
    observed = datetime.fromisoformat(deployment["created_on"])
    require(observed.utcoffset() is not None)
    return observed


def verify(deployments, expected):
    require(VERSION_ID.fullmatch(expected) is not None and type(deployments) is list and deployments)
    observed = [(timestamp(deployment), deployment) for deployment in deployments]
    current_at = max(when for when, _ in observed)
    current = [deployment for when, deployment in observed if when == current_at]
    require(len(current) == 1)
    versions = current[0].get("versions")
    require(type(versions) is list and len(versions) == 1 and isinstance(versions[0], dict))
    require(type(versions[0].get("percentage")) in (int, float) and versions[0]["percentage"] == 100
            and versions[0].get("version_id") == expected)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        content = sys.stdin.buffer.read(MAX_BYTES + 1)
        require(0 < len(content) <= MAX_BYTES)
        verify(json.loads(content), sys.argv[1])
    except (ValueError, TypeError, RecursionError, OverflowError):
        sys.exit("Worker readback did not confirm the exact current version.")

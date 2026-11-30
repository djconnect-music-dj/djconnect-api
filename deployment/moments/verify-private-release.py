"""Verify and stage only the seven source-bound private Worker artifact files."""
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path

WORKERS = {
    "callback-signer": "djconnect-moment-callback-signer",
    "core-authority": "djconnect-moment-core-authority",
}
FILES = {"source.json", "manifest.json", "api-binding.json"} | {
    f"{role}/{name}" for role in WORKERS for name in ("worker.mjs", "wrangler.jsonc")
}
HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON key")
    return result


def read_json(data):
    return json.loads(data, object_pairs_hook=unique_object)


def require(value):
    if not value:
        raise ValueError("Private Moment release verification failed")


def verify_release(archive, expected_source, expected_digest, output):
    require(re.fullmatch(r"[a-f0-9]{40}", expected_source))
    require(re.fullmatch(r"[a-f0-9]{64}", expected_digest))
    require(0 < archive.stat().st_size <= 1024 * 1024)
    require(sha(archive.read_bytes()) == expected_digest)
    contents = {}
    seen = set()
    with tarfile.open(archive, "r:gz") as package:
        for member in package:
            name = member.name.removeprefix("./")
            require(name not in seen)
            seen.add(name)
            if member.isdir():
                require(name in {".", "", *WORKERS})
                continue
            require(member.isfile() and name in FILES and 0 < member.size <= 262144)
            with package.extractfile(member) as source:
                contents[name] = source.read()
    require(set(contents) == FILES)
    require(read_json(contents["source.json"]) == {"schema": 1, "source_sha": expected_source})
    require(contents["api-binding.json"] == (HERE / "api-binding.json").read_bytes())
    manifest = read_json(contents["manifest.json"])
    require(set(manifest) == {"schema", "services", "api_binding_sha256"} and manifest["schema"] == 1)
    require(manifest["api_binding_sha256"] == sha(contents["api-binding.json"]))
    require(len(manifest["services"]) == len(WORKERS))
    verified_roles = set()
    for service in manifest["services"]:
        role = service["directory"]
        require(role in WORKERS and role not in verified_roles)
        config = contents[f"{role}/wrangler.jsonc"]
        source_config = read_json((HERE / f"{role}.jsonc").read_bytes())
        require(source_config["name"] == WORKERS[role])
        require(read_json(config) == {**source_config, "main": "worker.mjs", "no_bundle": True})
        require(service == {
            "directory": role, "worker": WORKERS[role], "config_sha256": sha(config),
            "worker_sha256": sha(contents[f"{role}/worker.mjs"]),
        })
        verified_roles.add(role)
    output.mkdir(mode=0o700)
    for role in WORKERS:
        (output / role).mkdir(mode=0o700)
    for name, data in contents.items():
        (output / name).write_bytes(data)


if __name__ == "__main__":
    try:
        archive_arg, source_arg, digest_arg, output_arg = sys.argv[1:]
        verify_release(Path(archive_arg), source_arg, digest_arg, Path(output_arg))
    except (ValueError, TypeError, KeyError, OSError, tarfile.TarError):
        sys.exit("Private Moment artifact rejected. No Worker operation ran.")

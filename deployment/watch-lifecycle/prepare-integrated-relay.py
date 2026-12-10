"""Combine independently authenticated Relay release inputs, deny-only.

Only an immutable protected build composition can supply Readback, Selector
and the joint no-provider verifier. Output is a preparation archive whether or
not they qualify. No cloud API, env readers, credential IO, or deploy mode.
"""
from dataclasses import dataclass
import gzip, hashlib, io, json, re, tarfile, zipfile

CHANNELS = frozenset({"ask_dj", "moments", "widgetkit", "live_activity", "watch_smart_stack"})
WATCH_ACTIONS = frozenset({"owner_snapshot", "pre_key_scope", "native_challenge", "native_register",
                           "native_status", "publication_challenge", "publication_dispatch"})
NEGATIVES = frozenset({"foreign_ha", "foreign_owner", "wrong_realm", "revoked",
                       "replayed", "unproved_signed_role", "public_fallback"})
SCOPE = "CLOSED_INTEGRATED_RELAY_PREPARATION_ONLY"
WATCH_PARTS = ("edge", "broker", "authority")
# This path is not a routable API; every generated config uses a deliberately
# distinct preparation name and cannot bind even the source-archive D1.
DENY = b'export default {fetch:async()=>new Response(null,{status:404,headers:{"cache-control":"no-store"}})};\n'
MAX_MEMBER = 8_000_000
MAX_EXPANDED = 24_000_000


@dataclass(frozen=True)
class Readback:
    """Archive pins from independent exact GitHub repository/run verification."""
    source: str
    source_tree: str
    final_run: str
    api_artifact: str
    api_zip_digest: str
    api_tar_digest: str
    watch_artifact: str
    watch_zip_digest: str
    watch_tar_digest: str
    rollback_source: str
    rollback_artifact: str
    rollback_tar_digest: str
    deployed_worker_version_digest: str
    exact_migrations: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Selector:
    """Returned only by independent protected verification, never from JSON."""
    source: str
    final_run: str
    input_set_digest: str
    binding_review_digest: str
    controller_receipt_digest: str


@dataclass(frozen=True)
class JointQualification:
    """Returned only by protected genuine no-provider verification."""
    source: str
    final_run: str
    input_set_digest: str
    binding_review_digest: str
    controller_receipt_digest: str
    signed_release_receipt_digest: str
    evidence_digest: str
    channels: frozenset[str]
    machine_actions: frozenset[str]
    negative_cases: frozenset[str]
    installation_pair_digests: tuple[str, str]
    outbound_provider_attempts: int


def require(good):
    if not good:
        raise ValueError("integrated_relay_preparation_input_rejected")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def hex64(value):
    return exact(value, r"[a-f0-9]{64}")


def run_id(value):
    return exact(value, r"[1-9][0-9]{0,19}")


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")


def document(raw):
    def pairs(xs):
        result = dict(xs)
        require(len(result) == len(xs))
        return result
    def reject_constant(_):
        require(False)
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)
    require(type(value) is dict)
    return value


def bounded_zip(raw, digest, member):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_MEMBER and sha(raw) == digest)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        require(len(entries) == 1 and entries[0].filename == member
                and 0 < entries[0].file_size <= MAX_MEMBER
                and not (entries[0].external_attr >> 16 & 0o170000) in {0o040000, 0o120000})
        return archive.read(entries[0])


def bounded_tar(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_MEMBER)
    files = {}
    seen = set()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
        for member in archive:
            require(len(seen) < 120 and (member.isfile() or member.isdir()))
            path = member.name.removeprefix("./")
            if path == "." and member.isdir():
                continue
            require(exact(path, r"[A-Za-z0-9._/-]+")
                    and all(piece not in ("", ".", "..") for piece in path.split("/")) and path not in seen)
            seen.add(path)
            if member.isfile():
                require(0 <= member.size <= MAX_MEMBER)
                total += member.size
                require(total <= MAX_EXPANDED)
                files[path] = archive.extractfile(member).read()
    return files


def closed_config(part, worker_entry):
    return {
        "name": f"djc-relay-integrated-{part}-closed-preparation",
        "main": worker_entry,
        "workers_dev": False,
        "preview_urls": False,
        "send_metrics": False,
        "routes": [],
        "compatibility_date": "2026-06-20",
        "compatibility_flags": ["nodejs_compat"],
    }


def _watch_files(watch, trusted):
    manifest = document(watch["artifact-proof.json"])
    require(manifest["kind"] == "shared_watch_machine_preparation_artifact"
            and manifest["source_sha"] == trusted.source and manifest["final_run_id"] == trusted.final_run
            and all(manifest[k] is False for k in ("activation_allowed", "real_provider_egress", "live_resources_changed")))
    outputs = {k: v for k, v in watch.items() if k != "artifact-proof.json"}
    expected = {"LICENSE", "THIRD_PARTY_NOTICES.md", "THIRD_PARTY_LICENSES_V1.md", "watch-machine-assembly-plan-v1.json"}
    for part in WATCH_PARTS:
        expected.update({f"watch-machine-{part}.mjs", f"watch-machine-{part}.closed.jsonc"})
    require(set(outputs) == expected
            and manifest["outputs_sha256"] == {k: sha(v) for k, v in outputs.items()})
    plan = document(watch["watch-machine-assembly-plan-v1.json"])
    require(plan["status"] == "BLOCKED_PENDING_PROTECTED_RESOURCE_READBACK" and plan["activation_allowed"] is False
            and plan["release_scope"] == "ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE"
            and plan["access"] == {"issuer": None, "audience": None, "bridge_service_identity": None, "endpoint": None,
                                   "http_path": "/v1/watch/moments/machine", "authorize_per_ha": False})
    for part in WATCH_PARTS:
        bundled_config = document(watch[f"watch-machine-{part}.closed.jsonc"])
        expected_v1 = closed_config(part, f"./watch-machine-{part}.mjs")
        expected_v1["name"] = f"djc-watch-machine-{part}-candidate"
        require(bundled_config == expected_v1)
    return {"watch/" + k: v for k, v in watch.items()}


def _verify_api(api, trusted):
    require(trusted.source.encode("ascii") in api["release/bundle/index.js"])
    config = document(api["release/wrangler.jsonc"])
    require(config.get("name") == "djconnect-api" and "PROJECT_RELEASE_CATALOG_AUTHORITY" not in config.get("vars", {})
            and len(config.get("d1_databases", [])) == 1 and config["d1_databases"][0]["binding"] == "DB"
            and config["d1_databases"][0]["migrations_dir"] == "migrations"
            and all((x.get("binding") or x.get("name")) not in {"WATCH_MOMENTS_OWNER", "WATCH_MACHINE_BROKER_REPLAY"}
                    for x in config.get("services", []) + config.get("durable_objects",{}).get("bindings", [])))
    rows = tuple(sorted((k.removeprefix("release/migrations/"),sha(v))
                 for k,v in api.items() if k.startswith("release/migrations/")))
    require(rows == trusted.exact_migrations and rows and
            all(exact(k,r"[0-9]{4}_[a-z0-9_]+\.sql") for k,_ in rows)
            and len({k[:4] for k,_ in rows})==len(rows))


def _finish(files):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out,filename="",mtime=0,mode="wb") as compressed:
        with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.USTAR_FORMAT) as archive:
            for path, data in sorted(files.items()):
                entry = tarfile.TarInfo(path)
                entry.mtime,entry.mode,entry.size = 0,0o600,len(data)
                archive.addfile(entry,io.BytesIO(data))
    return out.getvalue()


def prepare(*, readback, api_zip, watch_zip, select_protected=None, verify_joint=None):
    """No effectful output: preparation sidecar to source evidence, never deployable."""
    require(type(readback) is Readback and exact(readback.source,r"[a-f0-9]{40}") and exact(readback.source_tree,r"[a-f0-9]{40}")
            and exact(readback.rollback_source,r"[a-f0-9]{40}") and readback.source != readback.rollback_source
            and all(run_id(x) for x in (readback.final_run, readback.api_artifact, readback.watch_artifact, readback.rollback_artifact))
            and len({readback.api_artifact, readback.watch_artifact, readback.rollback_artifact})==3
            and all(hex64(x) for x in (readback.api_zip_digest,readback.api_tar_digest,readback.watch_zip_digest,
                                       readback.watch_tar_digest,readback.rollback_tar_digest,readback.deployed_worker_version_digest)))
    api = bounded_zip(api_zip,readback.api_zip_digest,"djconnect-api-release.tar.gz")
    watch = bounded_zip(watch_zip,readback.watch_zip_digest,"watch-machine-assembly.tar.gz")
    require(sha(api)==readback.api_tar_digest and sha(watch)==readback.watch_tar_digest)
    _verify_api(bounded_tar(api),readback)
    files=_watch_files(bounded_tar(watch),readback)
    # Quarantine unchanged ordinary deployment input as a nested evidence
    # archive, never as the preparation package's Worker/config entrypoint.
    files["attested-inputs/djconnect-api-release.tar.gz"]=api
    files["closed/api-denied.mjs"]=DENY
    files["closed/api.wrangler.jsonc"]=canonical(closed_config("api","./api-denied.mjs"))+b"\n"
    body={"source_sha":readback.source,"source_tree":readback.source_tree,"final_run_id":readback.final_run,"api_artifact_id":readback.api_artifact,
          "watch_artifact_id":readback.watch_artifact,"api_archive_sha256":sha(api),"watch_archive_sha256":sha(watch),
          "frozen_rollback":{"source_sha":readback.rollback_source,"artifact_id":readback.rollback_artifact,
          "archive_sha256":readback.rollback_tar_digest,"worker_version_digest":readback.deployed_worker_version_digest}}
    pin=sha(canonical(body))
    status="CLOSED_PROTECTED_SELECTOR_UNBOUND"
    qualification_digest=None
    if select_protected is not None:
        require(callable(select_protected))
        selected=select_protected(readback,pin)
        if selected is not None:
            require(type(selected) is Selector and (selected.source,selected.final_run,selected.input_set_digest)==
                    (readback.source,readback.final_run,pin)
                    and hex64(selected.binding_review_digest) and hex64(selected.controller_receipt_digest))
            status="CLOSED_JOINT_QUALIFICATION_NOT_BOUND"
            if verify_joint is not None:
                require(callable(verify_joint))
                canary=verify_joint(selected)
                if canary is not None:
                    require(type(canary) is JointQualification and (
                            canary.source,canary.final_run,canary.input_set_digest,
                            canary.binding_review_digest,canary.controller_receipt_digest
                            )==(selected.source,selected.final_run,selected.input_set_digest,
                                selected.binding_review_digest,selected.controller_receipt_digest)
                            and hex64(canary.signed_release_receipt_digest) and hex64(canary.evidence_digest)
                            and type(canary.channels) is frozenset and canary.channels==CHANNELS
                            and type(canary.machine_actions) is frozenset and canary.machine_actions==WATCH_ACTIONS
                            and type(canary.negative_cases) is frozenset and canary.negative_cases==NEGATIVES
                            and type(canary.installation_pair_digests) is tuple and len(canary.installation_pair_digests)==2
                            and all(hex64(x) for x in canary.installation_pair_digests)
                            and len(set(canary.installation_pair_digests))==2
                            and type(canary.outbound_provider_attempts) is int and canary.outbound_provider_attempts==0)
                    status="CLOSED_JOINT_NO_PROVIDER_EVIDENCE_BOUND"
                    qualification_digest=canary.evidence_digest
    final={"schema_version":1,"kind":"integrated_relay_preparation_artifact","scope":SCOPE,"result":status,
           "activation_allowed":False,"production_eligible":False,"source":body,"input_set_digest":pin,
           "joint_evidence_digest":qualification_digest,"files_sha256":{k:sha(v) for k,v in files.items()}}
    files["integrated-preparation-proof.json"]=canonical(final)+b"\n"
    return _finish(files),final

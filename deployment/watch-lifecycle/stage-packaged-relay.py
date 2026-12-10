"""One loopback-only process using the genuine deny-only preparation archive."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('prepare_integrated_stage',ROOT/'prepare-integrated-relay.py')
packer = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = packer
spec.loader.exec_module(packer)


def load_migration(raw):
    # sqlite3 complete_statement recognizes trigger bodies / quoted separators;
    # every prepared SQL is passed unmodified to actual local D1.
    raw = raw.decode("utf-8")
    chunks, start = [], 0
    for at,c in enumerate(raw):
        if c==";" and sqlite3.complete_statement(raw[start:at+1]):
            statement=raw[start:at+1].strip()
            if statement:
                chunks.append(statement)
            start=at+1
    trailer=raw[start:].strip()
    if trailer and not all(not line.strip() or line.lstrip().startswith("--") for line in trailer.splitlines()):
        raise ValueError("unclosed staged migration")
    return chunks


def staged_files(archive, expected_sha):
    archive=Path(archive)
    packer.require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size<=packer.MAX_MEMBER)
    data=archive.read_bytes()
    packer.require(packer.hex64(expected_sha) and packer.sha(data)==expected_sha)
    files=packer.bounded_tar(data)
    proof=packer.document(files.pop("integrated-preparation-proof.json"))
    packer.require(proof["kind"]=="integrated_relay_preparation_artifact" and proof["scope"]==packer.SCOPE
                   and proof["activation_allowed"] is False and proof["production_eligible"] is False
                   and proof["result"].startswith("CLOSED_")
                   and proof["files_sha256"]=={k:packer.sha(v) for k,v in files.items()})
    provenance=proof["source"]
    packer.require(packer.sha(packer.canonical(provenance))==proof["input_set_digest"]
                   and packer.exact(provenance["source_sha"],r"[a-f0-9]{40}")
                   and packer.exact(provenance["source_tree"],r"[a-f0-9]{40}"))
    api_raw=files["attested-inputs/djconnect-api-release.tar.gz"]
    packer.require(packer.sha(api_raw)==provenance["api_archive_sha256"])
    api=packer.bounded_tar(api_raw)
    source=provenance["source_sha"].encode("ascii")
    packer.require(source in api["release/bundle/index.js"])
    original_watch=packer.document(files["watch/artifact-proof.json"])
    packer.require(original_watch["source_sha"]==provenance["source_sha"] and original_watch["final_run_id"]==provenance["final_run_id"]
                   and all(original_watch[k] is False for k in ("activation_allowed","live_resources_changed","real_provider_egress")))
    scripts={"api.mjs":api["release/bundle/index.js"]}
    for kind in packer.WATCH_PARTS:
        worker=files[f"watch/watch-machine-{kind}.mjs"]
        packer.require(packer.sha(worker)==original_watch["outputs_sha256"][f"watch-machine-{kind}.mjs"])
        scripts[f"watch-{kind}.mjs"]=worker
    migrations=[]
    for f, raw in sorted(api.items()):
        if f.startswith("release/migrations/"):
            name=f.split("/")[-1]
            packer.require(packer.exact(name,r"[0-9]{4}_[a-z0-9_]+\.sql"))
            migrations.append({"name":name,"sha256":packer.sha(raw),"sql":load_migration(raw)})
    packer.require(migrations and len({m["name"][:4] for m in migrations})==len(migrations))
    return scripts,{"source":provenance["source_sha"],"tree":provenance["source_tree"],"final_run":provenance["final_run_id"],"package_sha256":expected_sha,"migrations":migrations}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",required=True)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--toolchain-root",required=True,help="exact authorized Relay checkout with its locked installed deps")
    parser.add_argument("--node",required=True,help="absolute existing Node executable")
    parser.add_argument("--probe",action="store_true",help="run bounded loopback smoke then stop; default holds loopback listener")
    args=parser.parse_args()
    scripts,plan=staged_files(args.archive,args.sha256)
    checkout=Path(args.toolchain_root).resolve()
    node=Path(args.node).resolve()
    require=lambda ok: packer.require(ok)
    require(Path(args.node).is_absolute() and node.is_file() and os.access(node,os.X_OK))
    # No shell, no checkout mutation, no provider env. Toolchain can be the
    # exact reviewed source-equivalent checkout already used by local tests.
    env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","TMPDIR":"/private/tmp" if Path("/private/tmp").is_dir() else "/tmp",
         "GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1","GIT_TERMINAL_PROMPT":"0","GIT_NO_REPLACE_OBJECTS":"1"}
    def git(*args):
        return subprocess.check_output(["git","-C",str(checkout),*args],env=env,text=True,timeout=10).strip()
    require(bool(re.fullmatch(r"[a-f0-9]{40}",plan["source"])) and
            git("rev-parse","HEAD^{tree}")==git("rev-parse",plan["source"]+"^{tree}")==plan["tree"])
    require((checkout/"package-lock.json").is_file() and checkout.joinpath("node_modules/wrangler/package.json").is_file())
    with tempfile.TemporaryDirectory(prefix="djc-relay-loopback.",dir=env["TMPDIR"]) as td:
        root=Path(td)
        for f, raw in scripts.items():
            (root/f).write_bytes(raw)
            (root/f).chmod(0o600)
        (root/"plan.json").write_text(json.dumps(plan,separators=(",",":")))
        return subprocess.run([str(node),str(ROOT/"stage-packaged-relay.mjs"),str(root),str(checkout),
                               "probe" if args.probe else "serve"],env=env,check=False).returncode

if __name__=="__main__":
    sys.exit(main())

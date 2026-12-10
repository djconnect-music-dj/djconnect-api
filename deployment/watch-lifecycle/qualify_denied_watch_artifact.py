"""Call only with immutable selected bytes and already read independent pins.

Local CI tooling. No network lookup/provider path and no deployment authority.
"""
from io import BytesIO
from pathlib import Path
import os
import shutil
import subprocess
import tarfile
import tempfile

from consume_watch_machine_production import canonical, decode, need
from select_official_denied_watch_bootstrap import validate_official_bytes


def qualify_selected(raw, pins, *, toolchain_root):
    tar_bytes=validate_official_bytes(raw,pins)
    toolchain=Path(toolchain_root).resolve(strict=True)
    adapter=Path(__file__).with_name("qualify-denied-watch-workerd.mjs").resolve(strict=True)
    node=shutil.which("node")
    need(node is not None,"BOOTSTRAP_QUALIFICATION_NODE_UNAVAILABLE")
    with tempfile.TemporaryDirectory(prefix="watch-bootstrap-proof-") as directory:
        root=Path(directory)
        with tarfile.open(fileobj=BytesIO(tar_bytes),mode="r|gz") as archive:
            allowed={name+".mjs" for name,_,_ in pins.modules}
            for item in archive:
                name=item.name.removeprefix("./")
                if name in allowed:
                    (root/name).write_bytes(archive.extractfile(item).read())
        (root/"pins.json").write_bytes(canonical({"sha":pins.sha,"zip_sha256":pins.zip_sha256,
                "tar_sha256":pins.tar_sha256,"modules":pins.modules}))
        # Do not let inherited environment config introduce Node preloads,
        # proxy configuration, application secrets or a Cloudflare credential.
        env={"PATH":os.defpath,"TMPDIR":directory,"HOME":directory}
        result=subprocess.run([node,str(adapter),directory,str(toolchain)],env=env,check=True,
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45)
    row=decode(result.stdout)
    lock=decode((toolchain/"package-lock.json").read_bytes())
    version=lock["packages"]["node_modules/wrangler/node_modules/miniflare"]["version"]
    expected={"kind":"watch_denied_bootstrap_workerd_qualification_v1",
              "evidence_scope":"LOCAL_CLOSED_RUNTIME_ONLY","source_sha":pins.sha,
              "assembly_zip_sha256":pins.zip_sha256,"assembly_tar_sha256":pins.tar_sha256,
              "miniflare_version":version,"module_egress_attempts":0,"egress_trap_self_checks":1,
              "hosted_artifact_provenance_authenticated":False,"provider_resources_created":False,
              "apple_or_apns_proof":False,"production_eligible":False,"activation_allowed":False,
              "workloads":{role:{"module_sha256":sha,"sqlite_class":klass,
                   "resolved_durable_object_class":True,"configured_bindings":0,"default_404s":7}
                   for role,sha,klass in pins.modules}}
    need(canonical(row)==canonical(expected),"BOOTSTRAP_QUALIFICATION_OUTPUT_MISMATCH")
    return canonical(expected)+b"\n"

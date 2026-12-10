from dataclasses import replace
from io import BytesIO
from pathlib import Path
import os
import subprocess
import tarfile
import unittest
from zipfile import ZipFile

from consume_watch_machine_production import Denied, canonical, decode, digest
from qualify_denied_watch_artifact import qualify_selected
from select_official_denied_watch_bootstrap import ROLES, ZIP_MEMBER
from test_select_official_denied_watch_bootstrap import ARTIFACT, PINS

TOOLCHAIN=os.environ.get("DJC_BOOTSTRAP_LOCAL_TOOLCHAIN")


def modeled_successor(*,bad_class=False,egress=False):
    """Model content only, never an authenticated builder or approval."""
    files={}
    for role,klass in ROLES:
        function='return fetch("https://denied-fixture.invalid/");' if egress else 'return new Response(null,{status:404});'
        base="" if bad_class else " extends DurableObject"
        files[role+".mjs"]=(f'import {{DurableObject}} from "cloudflare:workers";\n'
                            f'export class {klass}{base} {{}}\n'
                            f'export default {{async fetch(){{ {function} }}}};').encode()
        files[role+".closed.jsonc"]=canonical({"name":"djc-"+role+"-candidate","main":"./"+role+".mjs",
               "compatibility_date":"2026-06-20","compatibility_flags":["nodejs_compat"],
               "workers_dev":False,"preview_urls":False,"send_metrics":False,"routes":[]})
    output_digests={key:digest(value) for key,value in files.items()}
    new="b"*40
    files["artifact-proof.json"]=canonical({"kind":"shared_watch_machine_preparation_artifact","source_sha":new,
          "final_run_id":"78","activation_allowed":False,"real_provider_egress":False,"live_resources_changed":False,
          "outputs_sha256":output_digests})
    out=BytesIO()
    with tarfile.open(fileobj=out,mode="w:gz") as t:
        for name,value in files.items():
            item=tarfile.TarInfo(name)
            item.size=len(value)
            t.addfile(item,BytesIO(value))
    bundle=out.getvalue()
    out=BytesIO()
    with ZipFile(out,"w") as z:
        z.writestr(ZIP_MEMBER,bundle)
    raw=out.getvalue()
    return raw,replace(PINS,sha=new,final_run_id="78",
       modules=tuple((role,output_digests[role+".mjs"],klass) for role,klass in ROLES),
       zip_sha256=digest(raw),tar_sha256=digest(bundle))


@unittest.skipUnless(TOOLCHAIN,"optional local locked Workerd toolchain")
class QualifyTest(unittest.TestCase):
    def assert_report(self,raw,pins):
        output=qualify_selected(raw,pins,toolchain_root=TOOLCHAIN)
        row=decode(output)
        self.assertEqual(row["source_sha"],pins.sha)
        self.assertFalse(row["hosted_artifact_provenance_authenticated"])
        self.assertEqual(row["module_egress_attempts"],0)
        for role,sha,klass in pins.modules:
            self.assertEqual(row["workloads"][role],{"module_sha256":sha,"sqlite_class":klass,
                   "resolved_durable_object_class":True,"configured_bindings":0,"default_404s":7})
        return output

    @unittest.skipUnless(ARTIFACT,"optional genuine saved historic archive")
    def test_exact_historic_actual_workerd(self):
        self.assert_report(Path(ARTIFACT).read_bytes(),PINS)

    def test_modeled_successor_actual_workerd(self):
        self.assert_report(*modeled_successor())

    def test_egress_and_wrong_class_never_emit_proof(self):
        for changed in ({"egress":True},{"bad_class":True}):
            with self.subTest(changed=changed), self.assertRaises(subprocess.CalledProcessError):
                self.assert_report(*modeled_successor(**changed))

    def test_mismatch_refused_before_runtime(self):
        raw,pins=modeled_successor()
        with self.assertRaises(Denied):
            qualify_selected(raw,replace(pins,tree="f"*40,zip_sha256="a"*64),toolchain_root=TOOLCHAIN)

from io import BytesIO
import tarfile
import unittest

from consume_watch_machine_production import Denied, check_integrated_artifact, decode, digest
from package_integrated_closed import (
    BINDINGS, BUILDER, CLOSED_BINDINGS, COMPILED, RELAY_ID, package_closed,
)

COORDS = {"source_sha": "a" * 40, "final_run_id": "11", "final_run_attempt": "1",
          "builder_run_id": "12", "builder_run_attempt": "2"}
FROZEN = {name: b"export default {};\n" for name in COMPILED}


def verified(coordinates, modules):
    return {"kind": "verified_fresh_integrated_compile_v1", "repository_id": RELAY_ID,
            "workflow_path": BUILDER, "source_tree": "b" * 40, "toolchain_sha256": "e" * 64,
            "joint_evidence_sha256": "f" * 64, "provider_attempts": 0,
            "module_sha256": modules, **coordinates}


class FreshCombinedTest(unittest.TestCase):
    def package(self, *, files=FROZEN, authority=verified):
        return package_closed(coordinates=COORDS, compiled=files, verify_build=authority)

    def test_exact_consumer_and_reproducibility(self):
        name, member, payload = self.package()
        self.assertEqual(name, f"integrated-relay-production-{'a' * 40}-2")
        self.assertEqual(member, "integrated-relay-release.tar.gz")
        self.assertEqual(self.package(files=dict(reversed(list(FROZEN.items()))))[2], payload)
        check_integrated_artifact(payload, COORDS)
        with tarfile.open(fileobj=BytesIO(payload), mode="r:gz") as pkg:
            self.assertEqual(decode(pkg.extractfile(BINDINGS).read()), CLOSED_BINDINGS)

    def test_no_authority_no_output(self):
        for authority in (None, lambda *_: {}, lambda *_: None):
            with self.subTest(authority=authority), self.assertRaises(Denied):
                self.package(authority=authority)

    def test_old_assembly_and_normal_paths_are_unaccepted(self):
        for wrong in ("api-release-artifact.yml", "watch-machine-assembly-artifact.yml"):
            def ordinary(c, m):
                return {**verified(c, m), "workflow_path": ".github/workflows/" + wrong}
            with self.subTest(wrong=wrong), self.assertRaises(Denied):
                self.package(authority=ordinary)
        with self.assertRaises(Denied):
            self.package(files={"djconnect-api-release.tar.gz": b"old",
                                "watch-machine-assembly.tar.gz": b"old"})

    def test_pins_cannot_be_replayed_or_mutated(self):
        for changed in (
            {"source_sha": "b" * 40}, {"builder_run_attempt": "1"}, {"final_run_attempt": "3"},
            {"provider_attempts": 1}, {"provider_attempts": False},
            {"module_sha256": {name: digest(raw + b"bad") for name, raw in FROZEN.items()}},
        ):
            with self.subTest(changed=changed), self.assertRaises(Denied):
                self.package(authority=lambda c, m: {**verified(c, m), **changed})

    def test_externally_supplied_bindings_are_unaccepted(self):
        with self.assertRaises(Denied):
            self.package(files={**FROZEN, BINDINGS: b'{"routes":["unsafe"]}'})


if __name__ == "__main__":
    unittest.main()

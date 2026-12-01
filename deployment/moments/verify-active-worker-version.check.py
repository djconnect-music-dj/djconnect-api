"""Regression on real Wrangler deployment ordering and active-version fences."""

import json
from pathlib import Path
import subprocess
import sys
import unittest


VERIFIER = Path(__file__).with_name("verify-active-worker-version.py")
OLD = "02aaa37b-385b-4e15-a939-d9e807f5e734"
NEW = "b457393e-6dcc-4efb-a369-11eb44cbd7cf"


def deployment(created_on, version, percentage=100):
    return {"created_on": created_on, "versions": [{"version_id": version, "percentage": percentage}]}


class ActiveWorkerVersionTest(unittest.TestCase):
    def run_readback(self, payload, expected):
        return subprocess.run([sys.executable, str(VERIFIER), expected], input=json.dumps(payload),
                              capture_output=True, text=True, check=False)

    def test_orders_by_instant_instead_of_position_or_string(self):
        old = deployment("2026-12-01T14:00:00+01:00", OLD)
        new = deployment("2026-12-01T13:39:41.781289Z", NEW)
        self.assertEqual(self.run_readback([old, new], NEW).returncode, 0)
        self.assertEqual(self.run_readback([new, old], NEW).returncode, 0)
        self.assertNotEqual(self.run_readback([old, new], OLD).returncode, 0)

    def test_rejects_split_traffic_and_ambiguous_time(self):
        at = "2026-12-01T13:39:41.781289Z"
        self.assertNotEqual(self.run_readback([deployment(at, OLD), deployment(at, NEW)], NEW).returncode, 0)
        self.assertNotEqual(self.run_readback([deployment(at, NEW, 90)], NEW).returncode, 0)
        self.assertNotEqual(self.run_readback([deployment("2026-12-01T13:39:41", NEW)], NEW).returncode, 0)


if __name__ == "__main__":
    unittest.main()

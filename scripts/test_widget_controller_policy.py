"""Check the signed controller policy transition and its prior authority."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import validate_rendezvous_deployment_plan as v


class WidgetControllerPolicyTests(unittest.TestCase):
    def test_widget_controller_policy_retains_exact_previous_authority(self):
        name = v.WIDGET_CONTROLLER_POLICY
        current = v.safe_path(name).read_bytes()
        previous = v.before_widget_controller(name)
        self.assertEqual(v.digest(previous), v.mobile_project_release_delta()['reference_additions'][name])
        self.assertEqual(v.digest(current), v.decode(v.safe_path('docs/rendezvous/deployment-preparation-v1.json').read_bytes())['reference_hashes'][name])
        for scope, item in v.decode(current)['scopes'].items():
            self.assertEqual(item['authority'], v.decode(previous)['scopes'][scope]['authority'])
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / 'candidate'
            with patch.object(v, 'safe_path', return_value=candidate):
                for invalid in (previous, current + b' '):
                    candidate.write_bytes(invalid)
                    with self.assertRaises(ValueError):
                        v.before_widget_controller(name)

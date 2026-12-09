"""No network: capture one genuinely signed mounted Core Activity fixture."""
import base64
import json
import os
import unittest
from pathlib import Path
from tests.test_native_live_activity_target import TargetTests
from custom_components.djconnect.live_activity_target_wire import PLAYBACK_UPDATE_PATH

class Capture(TargetTests):
    async def direct_fixture(self):
        await super().direct_fixture()
        native_id = "5988C1EC-266A-4435-968C-08E04AE98B7D"
        self.request["presentation_id"] = native_id
        self.request["presentation_generation"] = "591FE36E-DBD5-44A3-B59D-65D62123EDDD"
        attributes = json.dumps({"presentationID": native_id}, separators=(",", ":")).encode()
        self.request["attributes_utf8_b64u"] = base64.urlsafe_b64encode(attributes).decode().rstrip("=")

    async def upstream(self, origin, path, body, headers, **guards):
        result = await super().upstream(origin, path, body, headers, **guards)
        if path == PLAYBACK_UPDATE_PATH:
            assert result.status == 200
            data = {"proof": body, "challenge": self.update_challenge, "original": self.registered_original,
                    "pairedOriginal": self.transport_original,
                    "roleSPKI": base64.b64encode(self.role_spki).decode(),
                    "coreSPKI": base64.b64encode(self.neutral_spki).decode(),
                    "token": self.raw_token.hex()}
            Path(os.environ["DJC_ACTIVITY_CAPTURE"]).write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        return result

result = unittest.TextTestRunner().run(unittest.TestSuite([Capture("test_private_playback_data_is_routed_only_with_exact_explicit_scope")]))
raise SystemExit(not result.wasSuccessful())

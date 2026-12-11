"""Capture only synthetic portable alert envelopes and their fixture public keys."""
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.test_native_installation_runtime import NativeInstallationRuntimeTests


class Capture(NativeInstallationRuntimeTests):
    async def paired_transport_fixture(self, **args):
        neutral, paired = await super().paired_transport_fixture(**args)
        self.pair_requests = paired
        return neutral, paired

    async def capture_call(self, path, send):
        transport = self.service.transport
        sender = transport._post
        captured = []

        async def collect(origin, route, body, headers, **options):
            result = await sender(origin, route, body, headers, **options)
            if route == path:
                captured.append(body)
            return result

        with patch.object(transport, "_post", collect):
            self.assertEqual((await send())["state"], "provider_accepted")
        self.assertEqual(len(captured), 1)
        self.export = {"packet": captured[0], "spki": next(
            body["core_public_key_spki_b64"] for route, body in self.pair_requests
            if route.endswith("/register") and "core_public_key_spki_b64" in body
        )}

    async def test_capture_mac_ask(self):
        await self.ordinary_ask_dj_fixture(apns_environment="sandbox", client_type="macos")
        await self.capture_call("/v1/push/ask-dj/outbound/macos/dispatch",
                                lambda: self.send_ordinary_ask_dj(client_type="macos"))

    async def capture_moment(self, client, realm):
        _, publication, _, _ = await self.portable_moment_fixture(apns_environment=realm, client_type=client)

        async def current():
            return True

        await self.capture_call(f"/v1/push/moments/outbound/{client}/dispatch",
            lambda: self.service._portable_moments.send_once(
                self.runtime, self.runtime.pairing_device_id, publication, current, client_type=client))

    async def test_capture_ios_moments(self):
        await self.capture_moment("ios", "production")

    async def test_capture_mac_moments(self):
        await self.capture_moment("macos", "sandbox")


cases = {name: Capture("test_capture_" + name) for name in ("mac_ask", "ios_moments", "mac_moments")}
result = unittest.TextTestRunner().run(unittest.TestSuite(cases.values()))
if not result.wasSuccessful():
    raise SystemExit(1)
Path(os.environ["DJC_ORDINARY_ALERT_CAPTURE"]).write_text(
    json.dumps({name: case.export for name, case in cases.items()}, sort_keys=True), encoding="utf-8"
)

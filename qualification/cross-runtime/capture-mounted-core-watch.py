"""Local test only: capture real mounted Core's signed Watch publication proof."""
import base64
import json
import os
from pathlib import Path
from unittest import TestSuite, TextTestRunner
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from tests.watch_stock_relay_runtime_cases import StockRelayRuntimeTests, SignedRPC

original = SignedRPC.watch_publication
async def capture(self, proof, action, wire, guard):
    result = await original(self, proof, action, wire, guard)
    if action == "publication_challenge":
        details = {k: getattr(self.bound.native.receiver, k) for k in ("receiver", "incarnation", "epoch")}
        claims = json.loads(base64.urlsafe_b64decode(proof.split(".")[1] + "=="))
        event = json.loads(wire)
        assert event["ha_install_id"] == claims["installation"]
        key = self.machine_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption())
        # Only the freshly generated unit-test key, never from a device/real installation.
        Path(os.environ["DJC_WATCH_CAPTURE"]).write_text(json.dumps({
            "proof": proof, "wire": wire, "event": event, "claims": claims, "receiver": details,
            "fixturePrivateKeyPKCS8": base64.b64encode(key).decode(),
        }, sort_keys=True), encoding="utf-8")
    return result

with patch.object(SignedRPC, "watch_publication", capture):
    result = TextTestRunner().run(TestSuite([StockRelayRuntimeTests(
        "test_stock_publication_uses_named_role_once_after_retained_first_key")]))
raise SystemExit(not result.wasSuccessful())

"""Capture the actual Core registry's synthetic WidgetKit request and route fences."""
import json
import os
import unittest
from pathlib import Path

from tests.test_surface_push_events import SurfaceEventTests


class Capture(SurfaceEventTests):
    async def test_capture_widget_handoff(self):
        first = await self.signal()
        replay = await self.signal()
        self.assertTrue(first["provider_accepted"])
        self.assertTrue(replay["replayed"])
        self.assertEqual([action for action, _ in self.f.calls], ["register", "event"])
        register, event = [body for _, body in self.f.calls]
        self.assertEqual(event["event"], "widget_reload")
        self.assertEqual(set(event), {
            "contract_version", "registration_id", "generation", "revision",
            "operation_id", "binding_id", "device_binding", "owner_binding", "event",
        })
        fields = ("registration_id", "generation", "revision", "binding_id", "device_binding", "owner_binding")
        self.assertTrue(all(event[key] == register[key] for key in fields))
        out = {"clock_ms": self.f.clock[0], "register": register, "event": event}
        Path(os.environ["DJC_WIDGET_CAPTURE"]).write_text(json.dumps(out, sort_keys=True), encoding="utf-8")


suite = unittest.TestSuite([Capture("test_capture_widget_handoff")])
raise SystemExit(not unittest.TextTestRunner().run(suite).wasSuccessful())

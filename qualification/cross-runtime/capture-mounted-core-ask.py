"""Capture the synthetic request emitted by the actual Core Ask DJ sender."""
import asyncio
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_push import FakeSession, PushTest


async def capture():
    PushTest.setUpClass()
    fixture = PushTest()
    runtime = fixture._runtime()
    runtime.entry.options["ha_install_id"] = "joint-offline-ask-core-fixture"
    runtime.entry.options["api_base_url"] = "https://relay-fixture.invalid"
    device = "djconnect-ios-ABCDEFGHIJKL"
    runtime.device_status = {"app_state": "background"}
    fixture.push._remember_client_activity(runtime, device, "ios")
    session = FakeSession()
    with patch.object(fixture.central_api, "async_get_clientsession", lambda _: session):
        await fixture.push.async_send_ask_dj_device_event(
            SimpleNamespace(session=session), runtime, user_id="joint-offline-owner",
            device_id=device, client_type="ios", history_revision=None,
            needs_confirmation=False, is_current=lambda: True,
            client_message_id="E38AA4F3-F86B-4C33-BDBA-A80578C628D7",
            private_reply_expires_at=int(time.time()) + 60,
        )
    assert len(session.calls) == 1
    request = session.calls[0]
    assert request["url"] == "https://relay-fixture.invalid/v1/push/event"
    body = request["json"]
    assert set(body) == {
        "ha_install_id", "ha_user_hash", "event_type", "client_types",
        "target_device_id", "client_message_id", "private_reply_expires_at",
    }
    assert body["event_type"] == "ask_dj_private_device_response"
    Path(os.environ["DJC_ASK_CAPTURE"]).write_text(json.dumps(body, sort_keys=True), encoding="utf-8")


asyncio.run(capture())

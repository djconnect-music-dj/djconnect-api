"""Use the actual Core registry to emit synthetic native Apple widget events."""
import asyncio
import json
import os
from dataclasses import replace
from pathlib import Path

from tests.test_surface_push_registry import SurfaceRegistryTests
from tests.test_transport_operation_journal import identifier
from custom_components.djconnect.surface_push_wire import canonical


PROFILES = {
    # The shipped iPad client uses the iOS wire platform for WidgetKit.
    "ios": ("ios", "production", "dev.djconnect.ios", "dev.djconnect.ios.track-insight-widget", "DJConnectSessionWidget"),
    "ipados": ("ios", "production", "dev.djconnect.ios", "dev.djconnect.ios.track-insight-widget", "DJConnectSessionWidget"),
    "macos": ("macos", "sandbox", "dev.djconnect.mac", "dev.djconnect.mac.track-insight-widget", "DJConnectSessionWidget"),
    "watchos": ("watchos", "production", "dev.djconnect.ios.watch", "dev.djconnect.ios.watch.complications", "DJConnectComplication"),
}


async def capture(profile):
    platform, realm, app, extension, kind = PROFILES[profile]
    f = SurfaceRegistryTests()
    await f.asyncSetUp()
    target = {"app_bundle_id": app, "extension_bundle_id": extension, "widget_kind": kind}
    f.payload.update(
        device_id=f"djconnect-{platform}-ABCDEF123456", client_type=platform, platform=platform,
        target={**target, "instance_id": "cross-runtime-native-widget-fixture"},
        apns_environment=realm,
    )
    policy = json.loads(f.purpose.policy_json)
    policy.update(platform=platform, apns_environment=realm, target=target,
                  original_grant_expires_at_ms=f.clock[0] + 100_000)
    f.purpose = replace(f.purpose, device_binding="5"*64, owner_binding="6"*64,
                        binding_id="9"*64, policy_json=canonical(policy))
    f.admission = replace(f.admission, device="5"*64, owner="6"*64, binding="9"*64,
                          purpose=f.purpose)

    async def accept(action, payload):
        if action != "event":
            return f.ack(action, payload)
        receipt = f.ack("register", {**payload, "expires_at_ms": registration["expires_at_ms"]})
        return {**receipt, "operation_state": "provider_accepted", "provider_status": 200}

    try:
        f.hook = accept
        registration = (await f.registry.register(f.intent(), f.admission))["registration"]
        expected = {key: registration[key] for key in ("registration_id", "generation", "revision")}
        result = await f.registry.signal_widget(f.admission, expected, operation_id=identifier(f.clock[0], 3))
        assert result["provider_accepted"] and [action for action, _ in f.calls] == ["register", "event"]
        register, event = [body for _, body in f.calls]
        assert register["target"]["widget_kind"] == kind
        assert event["event"] == "widget_reload"
        assert set(event) == {"contract_version", "registration_id", "generation", "revision",
            "operation_id", "binding_id", "device_binding", "owner_binding", "event"}
        return {"register": register, "event": event}
    finally:
        await f.registry.close()


async def main():
    captures = {profile: await capture(profile) for profile in PROFILES}
    Path(os.environ["DJC_NATIVE_WIDGET_CAPTURE"]).write_text(
        json.dumps(captures, sort_keys=True), encoding="utf-8"
    )


asyncio.run(main())

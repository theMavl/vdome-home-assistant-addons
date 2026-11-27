import asyncio
import unittest

from vdome.vdome_mqtt import (
    AVAILABILITY_TOPIC,
    DOORBELL_TOPIC,
    STATE_TOPIC,
    discovery_payloads,
    MqttBridge,
    parse_command,
    state_payload,
)


class DiscoveryTests(unittest.TestCase):
    def test_all_native_entities_share_one_device_and_availability(self):
        payloads = discovery_payloads()
        self.assertEqual(10, len(payloads))
        self.assertIn("homeassistant/event/vdome_doorbell/config", payloads)
        unique_ids = {payload["unique_id"] for payload in payloads.values()}
        self.assertEqual(10, len(unique_ids))
        for topic, payload in payloads.items():
            self.assertTrue(topic.endswith("/config"))
            self.assertEqual(["vdome"], payload["device"]["identifiers"])
            self.assertEqual(AVAILABILITY_TOPIC, payload["availability_topic"])

    def test_doorbell_is_a_non_state_event_entity(self):
        payload = discovery_payloads()["homeassistant/event/vdome_doorbell/config"]
        self.assertEqual("doorbell", payload["device_class"])
        self.assertEqual(["ring"], payload["event_types"])
        self.assertEqual(DOORBELL_TOPIC, payload["state_topic"])

    def test_state_based_entities_use_common_state_topic(self):
        payloads = discovery_payloads()
        state_entities = [payload for payload in payloads.values()
                          if payload.get("state_topic") == STATE_TOPIC]
        self.assertEqual(7, len(state_entities))
        self.assertTrue(all(payload["state_topic"] == STATE_TOPIC for payload in state_entities))


class StateTests(unittest.TestCase):
    def test_internal_status_is_reduced_to_public_mqtt_state(self):
        result = state_payload({
            "mts": "ready",
            "push": "reconnecting",
            "door": {"id": "entrance", "name": "Подъезд 1"},
            "auto_open": {"mode": "24h", "active": False, "expires_at": 123.5, "ready": True},
            "auto_hangup": True,
            "last_wake_up": 100.0,
            "last_fcm_frame": 99.0,
            "mqtt": {"status": "connected"},
        })
        self.assertEqual("Подъезд 1", result["door"])
        self.assertTrue(result["mts_ready"])
        self.assertFalse(result["fcm_ready"])
        self.assertEqual({"mode": "24h", "active": False, "expires_at": 123.5}, result["auto_open"])
        self.assertNotIn("mqtt", result)
        self.assertNotIn("last_fcm_frame", result)


class CommandTests(unittest.TestCase):
    def test_buttons(self):
        self.assertEqual(("open", None), parse_command("vdome/command/open", b"PRESS"))
        self.assertEqual(("register_fcm", None),
                         parse_command("vdome/command/register_fcm", b"PRESS"))

    def test_auto_open_accepts_native_and_display_values(self):
        self.assertEqual(("auto_open", "once"),
                         parse_command("vdome/command/auto_open", "once"))
        self.assertEqual(("auto_open", "24h"),
                         parse_command("vdome/command/auto_open", "24 часа"))

    def test_switch_values(self):
        self.assertEqual(("auto_hangup", True),
                         parse_command("vdome/command/auto_hangup", b"ON"))
        self.assertEqual(("auto_hangup", False),
                         parse_command("vdome/command/auto_hangup", b"false"))

    def test_invalid_commands_are_rejected(self):
        with self.assertRaises(ValueError):
            parse_command("vdome/command/open", b"OPEN")
        with self.assertRaises(ValueError):
            parse_command("vdome/command/auto_open", b"forever")
        with self.assertRaises(ValueError):
            parse_command("vdome/command/other", b"PRESS")


class CommandDispatchTests(unittest.IsolatedAsyncioTestCase):
    async def test_commands_use_runtime_operations(self):
        class Store:
            def get(self, key):
                return {"name": "Дверь", "intercomId": "panel", "lockNumber": 1} if key == "door" else None

            def event(self, *_args, **_kwargs):
                pass

        class Runtime:
            def __init__(self):
                self.lock = asyncio.Lock()
                self.store = Store()
                self.calls = []

            def status(self):
                return {}

            async def open(self, source, door):
                self.calls.append(("open", source, door["name"]))

            async def set_auto(self, value, source):
                self.calls.append(("auto_open", source, value))

            async def set_auto_hangup(self, value, source):
                self.calls.append(("auto_hangup", source, value))

            async def request_fcm_registration(self):
                self.calls.append(("register_fcm",))

            def set_mqtt(self, *_args):
                pass

        runtime = Runtime()
        bridge = MqttBridge(runtime, {})
        await bridge._execute("open", None)
        await bridge._execute("auto_open", "once")
        await bridge._execute("auto_hangup", True)
        await bridge._execute("register_fcm", None)
        self.assertEqual([
            ("open", "mqtt", "Дверь"),
            ("auto_open", "mqtt", "once"),
            ("auto_hangup", "mqtt", True),
            ("register_fcm",),
        ], runtime.calls)


if __name__ == "__main__":
    unittest.main()

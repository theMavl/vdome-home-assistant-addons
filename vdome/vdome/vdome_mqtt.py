"""MQTT Discovery bridge between VDome runtime and Home Assistant."""

import asyncio
import json
import logging
import os
import ssl
from dataclasses import dataclass

from .vdome_client import VdomeError


LOG = logging.getLogger("vdome")
AVAILABILITY_TOPIC = "vdome/status"
STATE_TOPIC = "vdome/state"
DOORBELL_TOPIC = "vdome/event/doorbell"
HA_STATUS_TOPIC = "homeassistant/status"
COMMAND_TOPICS = {
    "vdome/command/open": "open",
    "vdome/command/auto_open": "auto_open",
    "vdome/command/auto_hangup": "auto_hangup",
    "vdome/command/register_fcm": "register_fcm",
}
AUTO_OPTIONS = {
    "off": "Выключено",
    "once": "Следующий звонок",
    "24h": "24 часа",
}
ADDON_VERSION = "0.2.1"


@dataclass(frozen=True)
class MqttSettings:
    host: str
    port: int
    username: str
    password: str
    ssl: bool = False


def _device():
    return {
        "identifiers": ["vdome"],
        "name": "VDome",
        "manufacturer": "МТС",
        "model": "VDome Home Assistant App",
        "sw_version": ADDON_VERSION,
    }


def discovery_payloads():
    """Return discovery topic/payload pairs for one VDome device."""
    common = {
        "availability_topic": AVAILABILITY_TOPIC,
        "payload_available": "online",
        "payload_not_available": "offline",
        "device": _device(),
        "origin": {"name": "VDome Home Assistant App", "sw_version": ADDON_VERSION},
    }

    def entity(component, object_id, **payload):
        return (
            f"homeassistant/{component}/vdome_{object_id}/config",
            {**common, "unique_id": f"vdome_{object_id}", **payload},
        )

    mode_template = (
        "{{ {'off':'Выключено','once':'Следующий звонок','24h':'24 часа'}"
        ".get(value_json.auto_open.mode, 'Выключено') }}"
    )
    return dict([
        entity("button", "open", name="Открыть выбранную дверь", icon="mdi:door-open",
               command_topic="vdome/command/open", payload_press="PRESS"),
        entity("select", "auto_open", name="Автооткрытие", icon="mdi:door-open",
               command_topic="vdome/command/auto_open", state_topic=STATE_TOPIC,
               value_template=mode_template, options=list(AUTO_OPTIONS.values())),
        entity("switch", "auto_hangup", name="Автосброс звонка", icon="mdi:phone-hangup",
               command_topic="vdome/command/auto_hangup", state_topic=STATE_TOPIC,
               value_template="{{ 'ON' if value_json.auto_hangup else 'OFF' }}",
               payload_on="ON", payload_off="OFF"),
        entity("button", "register_fcm", name="Зарегистрировать FCM", icon="mdi:bell-sync",
               command_topic="vdome/command/register_fcm", payload_press="PRESS",
               entity_category="config"),
        entity("binary_sensor", "mts_session", name="Сессия МТС", device_class="connectivity",
               state_topic=STATE_TOPIC,
               value_template="{{ 'ON' if value_json.mts_ready else 'OFF' }}",
               payload_on="ON", payload_off="OFF", entity_category="diagnostic"),
        entity("binary_sensor", "fcm_ready", name="Соединение FCM", device_class="connectivity",
               state_topic=STATE_TOPIC,
               value_template="{{ 'ON' if value_json.fcm_ready else 'OFF' }}",
               payload_on="ON", payload_off="OFF", entity_category="diagnostic"),
        entity("binary_sensor", "auto_open_active", name="Автооткрытие активно",
               icon="mdi:door-open", state_topic=STATE_TOPIC,
               value_template="{{ 'ON' if value_json.auto_open.active else 'OFF' }}",
               payload_on="ON", payload_off="OFF"),
        entity("sensor", "selected_door", name="Выбранная дверь", icon="mdi:door",
               state_topic=STATE_TOPIC,
               value_template="{{ value_json.door or 'Не выбрана' }}"),
        entity("sensor", "fcm_status", name="Статус push/FCM", icon="mdi:bell",
               state_topic=STATE_TOPIC, value_template="{{ value_json.fcm }}",
               entity_category="diagnostic"),
        entity("event", "doorbell", name="Звонок в домофон", device_class="doorbell",
               state_topic=DOORBELL_TOPIC, event_types=["ring"]),
    ])


def state_payload(status):
    """Reduce the internal status to a stable, non-sensitive MQTT state."""
    door = status.get("door")
    auto_open = status.get("auto_open") or {}
    return {
        "mts": status.get("mts", "unknown"),
        "fcm": status.get("push", "unknown"),
        "mts_ready": status.get("mts") == "ready",
        "fcm_ready": status.get("push") == "ready",
        "door": door.get("name") if isinstance(door, dict) else None,
        "auto_open": {
            "mode": auto_open.get("mode", "off"),
            "active": bool(auto_open.get("active", False)),
            "expires_at": auto_open.get("expires_at"),
        },
        "auto_hangup": bool(status.get("auto_hangup", False)),
        "last_wake_up": status.get("last_wake_up"),
    }


def parse_command(topic, payload):
    """Validate a command message and return the runtime action and argument."""
    action = COMMAND_TOPICS.get(topic)
    if action is None:
        raise ValueError("unknown topic")
    try:
        value = payload.decode("utf-8").strip() if isinstance(payload, bytes) else str(payload).strip()
    except UnicodeDecodeError:
        raise ValueError("payload is not UTF-8") from None
    if action in {"open", "register_fcm"}:
        if value.upper() != "PRESS":
            raise ValueError("expected PRESS")
        return action, None
    if action == "auto_open":
        aliases = {label.casefold(): mode for mode, label in AUTO_OPTIONS.items()}
        mode = value.lower() if value.lower() in AUTO_OPTIONS else aliases.get(value.casefold())
        if mode is None:
            raise ValueError("invalid auto-open mode")
        return action, mode
    normalized = value.lower()
    if normalized in {"on", "true", "1"}:
        return action, True
    if normalized in {"off", "false", "0"}:
        return action, False
    raise ValueError("invalid switch state")


async def supervisor_mqtt_settings(session, token):
    """Get broker credentials from Supervisor without exposing them in logs."""
    from aiohttp import ClientError

    if not token:
        raise VdomeError("Supervisor token недоступен")
    try:
        async with session.get(
            "http://supervisor/services/mqtt",
            headers={"Authorization": f"Bearer {token}"},
        ) as response:
            if response.status != 200:
                raise VdomeError(f"Supervisor MQTT service вернул HTTP {response.status}")
            document = await response.json()
    except (ClientError, asyncio.TimeoutError, ValueError):
        raise VdomeError("Supervisor MQTT service недоступен") from None
    data = document.get("data") if isinstance(document, dict) else None
    if not isinstance(data, dict):
        raise VdomeError("Supervisor не вернул настройки MQTT")
    host = data.get("host")
    port = data.get("port")
    username = data.get("username")
    password = data.get("password")
    if not isinstance(host, str) or not host or type(port) is not int:
        raise VdomeError("Supervisor вернул неполные настройки MQTT")
    if not isinstance(username, str) or not isinstance(password, str):
        raise VdomeError("Supervisor вернул неполные настройки MQTT")
    return MqttSettings(host, port, username, password, bool(data.get("ssl", False)))


class MqttBridge:
    """Optional MQTT transport; failures never stop the Web UI runtime."""

    def __init__(self, runtime, environ=None):
        self.runtime = runtime
        self.environ = os.environ if environ is None else environ
        self.client = None
        self.loop = None
        self.connected = None
        self.republish = None
        self.stopping = False
        self.last_state = None

    def _set_status(self, status, detail):
        self.runtime.set_mqtt(status, detail)

    def _on_connect(self, client, _userdata, _flags, reason_code, _properties):
        if reason_code.is_failure:
            self.loop.call_soon_threadsafe(self.connected.clear)
            self.loop.call_soon_threadsafe(self._set_status, "unavailable", "Брокер отклонил подключение")
            return
        for topic in (*COMMAND_TOPICS, HA_STATUS_TOPIC):
            client.subscribe(topic, qos=1)
        self.loop.call_soon_threadsafe(self.connected.set)
        self.loop.call_soon_threadsafe(self.republish.set)
        self.loop.call_soon_threadsafe(self._set_status, "connected", "MQTT Discovery подключён")

    def _on_connect_fail(self, _client, _userdata):
        self.loop.call_soon_threadsafe(self._set_status, "unavailable", "Брокер MQTT недоступен")

    def _on_disconnect(self, _client, _userdata, _flags, _reason_code, _properties):
        if not self.stopping:
            self.loop.call_soon_threadsafe(self.connected.clear)
            self.loop.call_soon_threadsafe(self._set_status, "reconnecting", "Переподключение к MQTT")

    def _on_message(self, _client, _userdata, message):
        if message.topic == HA_STATUS_TOPIC:
            if message.payload.decode("utf-8", errors="ignore").strip().lower() == "online":
                self.loop.call_soon_threadsafe(self.republish.set)
            return
        try:
            command = parse_command(message.topic, message.payload)
        except ValueError as error:
            LOG.warning("mqtt_command_rejected topic=%s reason=%s", message.topic, str(error))
            return
        self.loop.call_soon_threadsafe(lambda: asyncio.create_task(self._execute(*command)))

    async def _execute(self, action, value):
        try:
            if action == "open":
                async with self.runtime.lock:
                    door = self.runtime.store.get("door")
                    if not door:
                        raise VdomeError("Сначала выбери дверь.")
                    await self.runtime.open("mqtt", door)
            elif action == "auto_open":
                await self.runtime.set_auto(value, "mqtt")
            elif action == "auto_hangup":
                await self.runtime.set_auto_hangup(value, "mqtt")
            elif action == "register_fcm":
                await self.runtime.request_fcm_registration()
        except (VdomeError, ValueError) as error:
            self.runtime.store.event("mqtt_command_error", command=action, reason=type(error).__name__)
        finally:
            self.publish_state(force=True)

    def publish_discovery(self):
        if self.client is None or not self.connected.is_set():
            return
        for topic, payload in discovery_payloads().items():
            self.client.publish(topic, json.dumps(payload, ensure_ascii=False), qos=1, retain=True)

    def publish_state(self, force=False):
        if self.client is None or not self.connected.is_set():
            return
        payload = json.dumps(state_payload(self.runtime.status()), ensure_ascii=False, sort_keys=True)
        if force or payload != self.last_state:
            self.client.publish(STATE_TOPIC, payload, qos=1, retain=True)
            self.last_state = payload

    def publish_doorbell(self, timestamp):
        if self.client is None or self.connected is None or not self.connected.is_set():
            return
        payload = json.dumps({"event_type": "ring", "timestamp": timestamp}, ensure_ascii=False)
        self.client.publish(DOORBELL_TOPIC, payload, qos=1, retain=False)

    async def _wait_connected(self, timeout):
        try:
            await asyncio.wait_for(self.connected.wait(), timeout=timeout)
            return True
        except asyncio.TimeoutError:
            return False

    async def _serve(self, settings):
        from paho.mqtt import client as mqtt

        self.connected = asyncio.Event()
        self.republish = asyncio.Event()
        self.client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id="vdome-home-assistant-addon",
            protocol=mqtt.MQTTv311,
        )
        self.client.username_pw_set(settings.username, settings.password)
        if settings.ssl:
            self.client.tls_set(cert_reqs=ssl.CERT_REQUIRED)
        self.client.will_set(AVAILABILITY_TOPIC, "offline", qos=1, retain=True)
        self.client.on_connect = self._on_connect
        self.client.on_connect_fail = self._on_connect_fail
        self.client.on_disconnect = self._on_disconnect
        self.client.on_message = self._on_message
        self.client.reconnect_delay_set(min_delay=2, max_delay=30)
        self.client.connect_async(settings.host, settings.port, keepalive=60)
        self.client.loop_start()
        if not await self._wait_connected(20):
            raise VdomeError("Не удалось подключиться к брокеру MQTT")
        self._set_status("connected", "MQTT Discovery подключён")
        while True:
            if self.republish.is_set():
                self.republish.clear()
                self.client.publish(AVAILABILITY_TOPIC, "online", qos=1, retain=True)
                self.publish_discovery()
                self.publish_state(force=True)
            self.publish_state()
            await asyncio.sleep(1)

    async def run(self):
        from aiohttp import ClientSession, ClientTimeout

        self.loop = asyncio.get_running_loop()
        timeout = ClientTimeout(total=10)
        async with ClientSession(timeout=timeout) as session:
            while True:
                try:
                    self._set_status("connecting", "Получаем настройки MQTT от Supervisor")
                    settings = await supervisor_mqtt_settings(session, self.environ.get("SUPERVISOR_TOKEN"))
                    await self._serve(settings)
                except asyncio.CancelledError:
                    raise
                except (VdomeError, OSError, RuntimeError) as error:
                    self._set_status("unavailable", str(error))
                    LOG.warning("mqtt_unavailable reason=%s", type(error).__name__)
                finally:
                    await self.close()
                await asyncio.sleep(30)

    async def close(self):
        client, self.client = self.client, None
        if client is None:
            return
        self.stopping = True
        try:
            if self.connected is not None and self.connected.is_set():
                info = client.publish(AVAILABILITY_TOPIC, "offline", qos=1, retain=True)
                await asyncio.to_thread(info.wait_for_publish, 2)
            client.disconnect()
        finally:
            await asyncio.to_thread(client.loop_stop)
            self.stopping = False
            if self.connected is not None:
                self.connected.clear()

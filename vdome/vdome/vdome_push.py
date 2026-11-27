"""FCM receiver and Web Push decoder for VDome."""

import asyncio
import hashlib
import json
import logging
import os
import re
import tempfile
import time
from base64 import b64decode, b64encode
from pathlib import Path
from urllib.parse import quote

from .vdome_client import VdomeError
from .vdome_env import FCM, FCM_PREVIOUS, EnvFile


PACKAGE = "ru.mts.vdome.resident"
SELF = "/domofon/api/security/v1/users/self"
LOG = logging.getLogger("vdome.push")
WEB_PUSH_PARAMS = {"crypto-key": "dh", "encryption": "salt"}


def save_json(document, path):
    file = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(file.name)
    try:
        with file:
            json.dump(document, file)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise VdomeError(f"Не удалось прочитать {path.name}.") from None


def receiver_user_id(session):
    profile = session.call("GET", SELF)
    try:
        user_id = profile["list"][0]["id"]
    except (KeyError, IndexError, TypeError):
        raise VdomeError("В ответе VDome отсутствует ID текущей учётки.") from None
    if not isinstance(user_id, str) or user_id in ("", ".", ".."):
        raise VdomeError("VDome вернул некорректный ID текущей учётки.")
    return user_id


def register_receiver(session, fcm_token, version, *, user_id=None):
    if user_id is None:
        user_id = receiver_user_id(session)
    session.call(
        "PUT", f"/domofon/api/security/v1/users/{quote(user_id, safe='')}",
        payload={
            "fcm_token": fcm_token,
            "payload": {
                "platform": "Android",
                "brand": "Local",
                "manufacturer": "Local",
                "model": "VDome FCM probe",
                "systemVersion": "Headless",
                "appVersion": {"versionName": version},
                "BundleId": PACKAGE,
                "is_debug": "false",
            },
        },
        expect_json=False,
    )


def padded_web_push_parameter(header, name):
    pattern = (rf'(?:^|[,;])[ \t]*{name}[ \t]*=[ \t]*'
               r'(?:(?P<quoted>"[A-Za-z0-9_-]+={0,2}")|(?P<token>[A-Za-z0-9_-]+={0,2}))'
               r'(?=[ \t]*(?:[,;]|$))')
    values = list(re.finditer(pattern, header, flags=re.IGNORECASE))
    if len(values) != 1:
        raise ValueError(f"Expected one Web Push parameter {name}")
    value = (values[0]["quoted"] or values[0]["token"]).strip('"').rstrip("=")
    return value + "=" * (-len(value) % 4)


def receiver_key_ref(credentials):
    return hashlib.sha256(credentials["keys"]["private"].encode()).hexdigest()[:16]


def save_web_push_sample(path, message, fields, message_id, credentials):
    if not message.raw_data or len(message.raw_data) > 65536:
        return
    try:
        save_json({
            "message": message_id,
            "receiver_key": receiver_key_ref(credentials),
            "headers": {name: fields[name] for name in WEB_PUSH_PARAMS if name in fields},
            "ciphertext": b64encode(message.raw_data).decode("ascii"),
        }, path)
        LOG.debug("fcm_capture_saved message=%s file=%s", message_id, path.name)
    except (OSError, KeyError, TypeError) as error:
        LOG.warning("fcm_capture_failed message=%s type=%s", message_id, type(error).__name__)


def replay_web_push(path, env=None):
    from firebase_messaging.fcmpushclient import DataMessageStanza

    sample = load_json(path)
    if sample is None:
        raise VdomeError(f"Сохранённый пакет {path.name} не найден.")
    env = EnvFile(path.parent / ".env") if env is None else env
    credentials = env.blob(FCM)
    config = env.firebase()
    if credentials is None or config is None:
        raise VdomeError("Для разбора нужны конфигурация Firebase и ключ получателя из .env.")
    if sample["receiver_key"] != receiver_key_ref(credentials):
        previous = env.blob(FCM_PREVIOUS)
        if previous is None or sample["receiver_key"] != receiver_key_ref(previous):
            raise VdomeError("Ключ приёмника изменился после сохранения пакета.")
        credentials = previous

    decoded = []
    receiver = create_receiver(config["config"], lambda data, *_: decoded.append(data), credentials, None)
    message = DataMessageStanza(persistent_id=sample["message"], raw_data=b64decode(sample["ciphertext"], validate=True))
    message.app_data.add(key="subtype", value=credentials["gcm"]["app_id"])
    for key, value in sample["headers"].items():
        if key in WEB_PUSH_PARAMS:
            message.app_data.add(key=key, value=value)
    receiver._handle_data_message(message)
    if not decoded:
        raise VdomeError("Не удалось расшифровать сохранённый пакет.")

    data = decoded[0].get("data", decoded[0])
    if isinstance(data, str):
        data = json.loads(data)
    if not isinstance(data, dict):
        raise VdomeError("Тело пакета расшифровано, но формат события неизвестен.")
    return {
        "message": sample["message"],
        "wake_up": data.get("action") == "wake_up",
        "has_caller": "caller" in data,
        "has_call": "call" in data,
        "has_timestamp": "ts" in data,
    }


def create_receiver(config, callback, credentials, persist, trace=None, *, capture_dir=None):
    try:
        from firebase_messaging import FcmPushClient, FcmRegisterConfig
    except ImportError:
        raise VdomeError("Установи зависимость командой python -m pip install firebase-messaging==0.4.5.") from None

    class VdomePushClient(FcmPushClient):
        def _app_data_by_key(self, message, key, do_not_raise=False):
            value = super()._app_data_by_key(message, key, do_not_raise)
            name = WEB_PUSH_PARAMS.get(key)
            if name is None or not value:
                return value
            # firebase-messaging removes the prefix before passing the value to its decoder.
            return f"{name}={padded_web_push_parameter(value, name)}"

        async def _handle_message(self, message):
            if trace:
                kind = type(message).__name__
                if kind == "LoginResponse" and str(message.error):
                    LOG.warning("fcm_login_rejected code=%s", message.error.code)
                trace(kind)
            await super()._handle_message(message)

        def _handle_data_message(self, message):
            # The stock handler expects encrypted Web Push. Android can send data fields directly.
            fields = {item.key: item.value for item in message.app_data}
            previous = self.callback_context
            self.callback_context = {
                "sender": getattr(message, "from", ""),
                "category": getattr(message, "category", ""),
            }
            message_id = hashlib.sha256(message.persistent_id.encode()).hexdigest()[:12]
            encrypted = "crypto-key" in fields or "encryption" in fields
            try:
                if encrypted:
                    if capture_dir is not None:
                        save_web_push_sample(capture_dir / "last_web_push.json", message, fields,
                                             message_id, self.credentials)
                    LOG.debug(
                        "fcm_data message=%s encoding=web_push field_count=%d ciphertext_bytes=%d "
                        "crypto_key_chars=%d encryption_chars=%d", message_id, len(fields), len(message.raw_data),
                        len(fields.get("crypto-key", "")), len(fields.get("encryption", "")),
                    )
                    super()._handle_data_message(message)
                elif self.credentials and fields.get("subtype") in (None, self.credentials["gcm"]["app_id"]):
                    LOG.debug("fcm_data message=%s encoding=android field_count=%d", message_id, len(fields))
                    self.callback(fields, message.persistent_id, self.callback_context)
                else:
                    LOG.info("fcm_data_skipped message=%s reason=subtype_mismatch", message_id)
            except Exception as error:
                if encrypted and capture_dir is not None:
                    save_web_push_sample(capture_dir / "last_failed_web_push.json", message, fields,
                                         message_id, self.credentials)
                LOG.warning("fcm_data_decode_error message=%s type=%s.%s", message_id,
                            type(error).__module__, type(error).__name__)
            finally:
                self.callback_context = previous

    return VdomePushClient(
        callback,
        FcmRegisterConfig(**config, bundle_id=PACKAGE),
        credentials,
        persist,
    )


def cached_fcm_token(credentials):
    try:
        token = credentials["fcm"]["registration"]["token"]
        gcm = credentials["gcm"]
        if isinstance(token, str) and token and all(gcm[key] for key in ("app_id", "android_id", "security_token")):
            return token
    except (AttributeError, KeyError, TypeError):
        pass
    raise VdomeError("В сохранённой регистрации FCM отсутствуют данные подключения.")


async def connect_receiver(receiver, *, register=True):
    started = time.monotonic()
    if register:
        LOG.info("fcm_checkin_started")
        try:
            token = await asyncio.wait_for(receiver.checkin_or_register(), timeout=45)
        except Exception as error:
            raise VdomeError(f"Не удалось получить FCM-токен ({type(error).__name__}).") from None
        LOG.info("fcm_token_ready elapsed_ms=%d", (time.monotonic() - started) * 1000)
    else:
        token = cached_fcm_token(receiver.credentials)
        LOG.info("fcm_saved_token_reused")

    await receiver.start()
    for _ in range(30):
        if receiver.is_started():
            LOG.info("fcm_mcs_login_accepted elapsed_ms=%d", (time.monotonic() - started) * 1000)
            return token
        await asyncio.sleep(1)
    raise VdomeError("Получатель не смог подключиться к FCM за 30 секунд.")

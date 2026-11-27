"""Read and atomically update the local VDome dotenv file."""

import fcntl
import json
import os
import re
import shlex
import tempfile
from base64 import urlsafe_b64decode, urlsafe_b64encode
from contextlib import contextmanager
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_ENV = DEFAULT_DATA_DIR / ".env"
FIREBASE_KEYS = {
    "project_id": "VDOME_FIREBASE_PROJECT_ID",
    "app_id": "VDOME_FIREBASE_APP_ID",
    "api_key": "VDOME_FIREBASE_API_KEY",
    "messaging_sender_id": "VDOME_FIREBASE_SENDER_ID",
}
FCM = "VDOME_FCM_CREDENTIALS"
FCM_PREVIOUS = "VDOME_FCM_PREVIOUS"
FCM_PENDING = "VDOME_FCM_PENDING"


@contextmanager
def exclusive(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def encode(value):
    if value is None:
        return None
    return urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode("ascii")


class EnvFile:
    def __init__(self, path=DEFAULT_ENV):
        self.path = path

    def values(self):
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return {}

        result = {}
        for line in lines:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, sep, value = line.partition("=")
            key = key.strip()
            if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                raise ValueError("Ожидаются строки KEY=VALUE в .env VDome.")
            try:
                values = shlex.split(value, comments=True)
            except ValueError:
                raise ValueError(f"Проверь формат {key} в .env VDome.") from None
            if len(values) > 1:
                raise ValueError(f"Укажи одно значение {key} в .env VDome.")
            result[key] = values[0] if values else ""
        return result

    def update(self, **changes):
        with exclusive(self.path.with_name(self.path.name + ".lock")):
            values = self.values()
            for key, value in changes.items():
                if value is None:
                    values.pop(key, None)
                else:
                    if "\n" in value or "\r" in value:
                        raise ValueError(f"Значение {key} должно занимать одну строку.")
                    values[key] = value
            file = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent, delete=False)
            temporary = Path(file.name)
            try:
                with file:
                    for key, value in values.items():
                        file.write(f"{key}={shlex.quote(value) if value else ''}\n")
                    file.flush()
                    os.fsync(file.fileno())
                temporary.replace(self.path)
            finally:
                temporary.unlink(missing_ok=True)

    def session_lock(self):
        return exclusive(self.path.parent / ".vdome-session.lock")

    def session(self):
        values = self.values()
        access = values.get("VDOME_ACCESS_TOKEN")
        refresh = values.get("VDOME_REFRESH_TOKEN")
        if not access and not refresh:
            return None
        if not access or not refresh:
            raise ValueError("Укажи оба токена VDOME_ACCESS_TOKEN и VDOME_REFRESH_TOKEN.")
        return {"accessToken": access, "refreshToken": refresh}

    def save_session(self, tokens):
        self.update(VDOME_ACCESS_TOKEN=tokens["accessToken"], VDOME_REFRESH_TOKEN=tokens["refreshToken"])

    def firebase(self):
        values = self.values()
        config = {key: values.get(var) for key, var in FIREBASE_KEYS.items()}
        version = values.get("VDOME_APP_VERSION")
        if not any(config.values()) and not version:
            return None
        if not all(config.values()) or not version:
            raise ValueError("В .env VDome неполная настройка Firebase.")
        return {"config": config, "version": version}

    def save_firebase(self, config, version):
        self.update(**{var: config[key] for key, var in FIREBASE_KEYS.items()}, VDOME_APP_VERSION=version)

    def blob(self, key):
        encoded = self.values().get(key)
        if not encoded:
            return None
        try:
            value = json.loads(urlsafe_b64decode(encoded))
        except (ValueError, UnicodeError):
            raise ValueError(f"В .env VDome повреждено значение {key}.") from None
        if not isinstance(value, dict):
            raise ValueError(f"В .env VDome повреждено значение {key}.")
        return value

    def binding(self):
        values = self.values()
        account = values.get("VDOME_FCM_ACCOUNT_SHA256")
        token = values.get("VDOME_FCM_TOKEN_SHA256")
        if not account and not token:
            return None
        if not account or not token:
            raise ValueError("В .env VDome отсутствует часть привязки FCM.")
        return {"account": account, "token": token}

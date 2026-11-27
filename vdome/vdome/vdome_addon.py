"""Home Assistant App runtime configuration and access control."""

import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from .vdome_client import VdomeError


ADDON_ENV = "VDOME_HA_ADDON"
API_TOKEN_ENV = "VDOME_HA_API_TOKEN"
DEFAULT_API_HOSTNAME = "63340071-vdome"
DEFAULT_TRUSTED_PROXIES = frozenset({"172.30.32.2"})
FIREBASE_OPTIONS = {
    "firebase_project_id": "VDOME_FIREBASE_PROJECT_ID",
    "firebase_app_id": "VDOME_FIREBASE_APP_ID",
    "firebase_api_key": "VDOME_FIREBASE_API_KEY",
    "firebase_sender_id": "VDOME_FIREBASE_SENDER_ID",
    "vdome_app_version": "VDOME_APP_VERSION",
}


@dataclass(frozen=True)
class AddonSettings:
    enabled: bool = False
    api_token: str | None = None
    api_base_url: str | None = None
    log_level: str = "DEBUG"
    trusted_proxies: frozenset[str] = DEFAULT_TRUSTED_PROXIES


def _enabled(value):
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _options(path):
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise VdomeError("Не удалось прочитать /data/options.json.") from None
    if not isinstance(document, dict):
        raise VdomeError("В /data/options.json ожидается JSON-объект.")
    return document


def load_addon_settings(data_dir: Path, env, environ=None):
    """Apply immutable app options and return runtime-only settings."""
    environ = os.environ if environ is None else environ
    if not _enabled(environ.get(ADDON_ENV, "")):
        return AddonSettings()

    import_path = Path(environ.get("VDOME_IMPORT_ENV", "/config/import.env"))
    if import_path.is_file():
        imported = type(env)(import_path).values()
        unexpected = sorted(key for key in imported if not key.startswith("VDOME_"))
        if unexpected:
            raise VdomeError(f"В import.env найдены неподдерживаемые ключи: {', '.join(unexpected)}.")
        env.update(**imported)
        import_path.unlink()

    options = _options(data_dir / "options.json")
    supplied = {
        option: str(options.get(option, "")).strip()
        for option in FIREBASE_OPTIONS
        if str(options.get(option, "")).strip()
    }
    if supplied and len(supplied) != len(FIREBASE_OPTIONS):
        missing = sorted(set(FIREBASE_OPTIONS) - set(supplied))
        raise VdomeError(
            "Заполни все параметры Firebase в конфигурации приложения. "
            f"Отсутствуют: {', '.join(missing)}."
        )
    if supplied:
        env.update(**{FIREBASE_OPTIONS[key]: value for key, value in supplied.items()})

    values = env.values()
    token = values.get(API_TOKEN_ENV)
    if not token:
        token = secrets.token_urlsafe(32)
        env.update(**{API_TOKEN_ENV: token})
    if len(token) < 32:
        raise VdomeError(f"{API_TOKEN_ENV} должен содержать не менее 32 символов.")

    hostname = str(options.get("api_hostname", DEFAULT_API_HOSTNAME)).strip()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", hostname):
        raise VdomeError("Проверь api_hostname в конфигурации приложения.")
    log_level = str(options.get("log_level", "info")).upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise VdomeError("Выбери log_level: debug, info, warning или error.")

    proxies = environ.get("VDOME_INGRESS_TRUSTED_PROXIES", "172.30.32.2")
    trusted = frozenset(value.strip() for value in proxies.split(",") if value.strip())
    if not trusted:
        raise VdomeError("Список доверенных ingress-прокси не должен быть пустым.")
    return AddonSettings(
        enabled=True,
        api_token=token,
        api_base_url=f"http://{hostname}:8080",
        log_level=log_level,
        trusted_proxies=trusted,
    )


def request_access(settings, remote, path, authorization=None):
    """Classify an app-mode request as ingress, API, or denied."""
    if not settings.enabled:
        return "standalone"
    if path == "/healthz" and remote in {"127.0.0.1", "::1"}:
        return "health"
    if remote in settings.trusted_proxies:
        return "ingress"
    if not path.startswith("/api/v1/"):
        return None
    scheme, separator, value = (authorization or "").partition(" ")
    if separator and scheme.lower() == "bearer" and secrets.compare_digest(value, settings.api_token or ""):
        return "api"
    return None

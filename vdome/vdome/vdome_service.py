"""Local VDome service for a resident account and Home Assistant."""

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager, suppress
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

from aiohttp import web

from .vdome_addon import load_addon_settings, request_access
from .vdome_client import CallExpired, ConnectionLost, ReauthRequired, RejectedRequest, VdomeError
from .vdome_client import VdomeSession, load_session, login_url, token_pair
from .vdome_env import DEFAULT_DATA_DIR, FCM, FCM_PENDING, FCM_PREVIOUS, FIREBASE_KEYS, PROJECT_ROOT, EnvFile, encode
from .vdome_mqtt import MqttBridge
from .vdome_push import cached_fcm_token, connect_receiver, create_receiver, load_json, receiver_user_id, register_receiver
from .vdome_sip import SipCredentials, SipDecliner, SipFailure


STATIC_DIR = PROJECT_ROOT / "static"
MAX_CALL_AGE = 30
CALL_END_DELAY = 1.5
SIP_DECLINE_DELAY = 3.5
CALL_END_CHECK_DELAYS = (2, 3, 5, 10, 15)
AUTO_OPEN_WINDOW = 24 * 60 * 60
AUTO_MODES = ("off", "once", "24h")
LOG = logging.getLogger("vdome")


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def ref(value):
    return digest(value)[:12] if isinstance(value, str) and value else "-"


def fields(value):
    if not isinstance(value, dict):
        return {}
    return {key: type(value[key]).__name__ for key in sorted(value)
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", key)}


def object_value(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def event_timestamp(value):
    if isinstance(value, str) and value.isdecimal():
        if len(value) > 13:
            return None
        value = int(value)
    if type(value) in (int, float):
        if 1_000_000_000_000 <= value < 10_000_000_000_000:
            return value / 1000
        return value if 1_000_000_000 <= value < 10_000_000_000 else None
    if isinstance(value, str):
        try:
            date = datetime.fromisoformat(value)
            return date.timestamp() if date.tzinfo is not None else None
        except (ValueError, OverflowError, OSError):
            pass
    return None


def call_history_match(history, call_ids):
    records = history.get("content", []) if isinstance(history, dict) else []
    if not isinstance(records, list):
        return None, []
    matched = None
    candidates = []
    for record in records:
        payload = object_value(object_value(record).get("payload"))
        call_id = payload.get("callId")
        if not isinstance(call_id, str):
            continue
        candidates.append(ref(call_id))
        if call_id in call_ids and (matched is None or event_timestamp(matched.get("finishedAt")) is None):
            matched = payload
    return matched, candidates


class RegistrationRequired(VdomeError):
    pass


class Store:
    def __init__(self, path):
        self.path = path
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS calls (id TEXT PRIMARY KEY, seen REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL NOT NULL,
                                                    kind TEXT NOT NULL, details TEXT NOT NULL);
            """)
            db.execute("DELETE FROM settings WHERE key = 'ha_token'")

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            yield db

    def get(self, key, default=None):
        with self.connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def put(self, **values):
        with self.connect() as db:
            db.executemany("INSERT OR REPLACE INTO settings VALUES (?, ?)",
                           [(key, json.dumps(value)) for key, value in values.items()])

    def claim_call(self, keys, *, consume_once=False):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            seen = any(db.execute("SELECT 1 FROM calls WHERE id = ?", (key,)).fetchone() for key in keys)
            if consume_once and not seen:
                claimed = db.execute("UPDATE settings SET value = ? WHERE key = 'auto_mode' AND value = ?",
                                     (json.dumps("off"), json.dumps("once"))).rowcount
                if claimed != 1:
                    return False
            db.executemany("INSERT OR IGNORE INTO calls VALUES (?, ?)", [(key, time.time()) for key in keys])
            return not seen

    def event(self, kind, **details):
        encoded = json.dumps(details, ensure_ascii=False)
        LOG.info("%s %s", kind, encoded)
        with self.connect() as db:
            db.execute("INSERT INTO events (ts, kind, details) VALUES (?, ?, ?)",
                       (time.time(), kind, encoded))

    def recent(self):
        with self.connect() as db:
            rows = db.execute("SELECT ts, kind, details FROM events ORDER BY id DESC LIMIT 100").fetchall()
        return [{"ts": ts, "kind": kind, **json.loads(details)} for ts, kind, details in rows]

    def legacy_registration_time(self):
        with self.connect() as db:
            return db.execute("""
                SELECT MAX(push.ts) FROM events AS push
                WHERE push.kind = 'push_registration_accepted' AND NOT EXISTS (
                    SELECT 1 FROM events AS login
                    WHERE login.kind = 'session_imported' AND login.id > push.id
                )
            """).fetchone()[0]

    def remove_legacy_secrets(self):
        with self.connect() as db:
            db.execute("PRAGMA secure_delete = ON")
            db.execute("DELETE FROM settings WHERE key IN ('session', 'fcm_binding')")


class Runtime:
    def __init__(self, store, firebase, version, directory, env=None):
        self.store = store
        self.env = EnvFile(directory / ".env") if env is None else env
        self.firebase = firebase
        self.version = version
        self.log_path = directory / "diagnostics.log"
        self.mts_status = "configured" if self.env.session() else "login_required"
        self.fcm_status = "configuration_required" if firebase is None else "starting"
        self.last_frame = None
        self.last_wake_up = None
        self.active_since = 0
        self.restart = asyncio.Event()
        self.lock = asyncio.Lock()
        self.inbox = asyncio.Queue(maxsize=32)
        self.call_checks = set()
        self.generation = 0
        self.registration_requested = False
        self.registering = False
        self.mqtt = None
        self.mqtt_status = {"status": "starting", "detail": "MQTT запускается"}

    def auto_rule(self):
        mode = self.store.get("auto_mode", "off")
        expires_at = self.store.get("auto_expires_at") if mode == "24h" else None
        if mode == "24h" and (expires_at is None or expires_at <= time.time()):
            return "off", None
        return mode, expires_at

    def status(self):
        mode, expires_at = self.auto_rule()
        enabled = mode != "off"
        door = self.store.get("door")
        ready = self.fcm_status == "ready" and self.mts_status == "ready" and bool(door)
        return {
            "mts": self.mts_status,
            "push": self.fcm_status,
            "push_registering": self.registration_requested or self.registering,
            "last_fcm_frame": self.last_frame,
            "last_wake_up": self.last_wake_up,
            "door": {"id": "entrance", "name": door["name"]} if door else None,
            "auto_open": {"mode": mode, "expires_at": expires_at, "enabled": enabled,
                          "ready": ready, "active": enabled and ready},
            "auto_hangup": self.store.get("auto_hangup", False),
            "mqtt": dict(self.mqtt_status),
        }

    def set_mqtt(self, status, detail):
        value = {"status": status, "detail": detail}
        if value != self.mqtt_status:
            self.mqtt_status = value
            self.store.event("mqtt_status", status=status, detail=detail)

    def set_fcm(self, status):
        if status != self.fcm_status:
            self.fcm_status = status
            self.store.event("push_status", status=status)

    def session(self):
        if self.mts_status == "login_required":
            raise ReauthRequired("Подключи учётку через МТС ID.")
        return VdomeSession(load_session(self.env), persist=self.env.save_session)

    async def mts(self, operation):
        def run():
            with self.env.session_lock():
                return operation(self.session())

        try:
            result = await asyncio.to_thread(run)
        except ReauthRequired:
            self.mts_status = "login_required"
            self.restart.set()
            self.store.event("mts_login_required")
            raise
        self.mts_status = "ready"
        return result

    def save_doors(self, doors):
        previous = self.store.get("door")
        match = None
        if previous:
            match = next((door for door in doors if (
                door["intercomId"], door["lockNumber"]
            ) == (previous["intercomId"], previous["lockNumber"])), None)
        if not match and len(doors) == 1:
            match = doors[0]
        self.store.put(doors=doors, door=match)

    async def load_initial_doors(self):
        while self.mts_status != "login_required":
            async with self.lock:
                if self.store.get("doors") is not None:
                    return
                try:
                    doors = await self.mts(lambda session: list(session.list_doors()))
                except ReauthRequired:
                    return
                except (VdomeError, ValueError, TypeError, KeyError) as error:
                    self.store.event("door_discovery_error", reason=type(error).__name__,
                                     http=getattr(error, "status", None))
                else:
                    self.save_doors(doors)
                    return
            await asyncio.sleep(10)

    async def import_session(self, pair):
        def validate():
            with self.env.session_lock():
                candidate = VdomeSession(pair, persist=lambda _pair: None)
                doors = list(candidate.list_doors())
                self.store.put(auto_mode="off", auto_expires_at=None)
                self.env.save_session(candidate.tokens)
                return doors

        async with self.lock:
            doors = await asyncio.to_thread(validate)
            self.save_doors(doors)
            self.mts_status = "ready"
            self.generation += 1
            self.restart.set()
            self.store.event("session_imported", doors=len(doors))

    async def configure_door(self, index):
        async with self.lock:
            doors = self.store.get("doors", [])
            if type(index) is not int or not 0 <= index < len(doors):
                raise VdomeError("Выбери дверь из списка МТС.")
            self.store.put(door=doors[index], auto_mode="off", auto_expires_at=None)
            self.store.event("door_selected", panel=ref(doors[index]["intercomId"]),
                             lock=doors[index]["lockNumber"])

    async def set_auto(self, mode, source):
        if mode not in AUTO_MODES:
            raise VdomeError("Выбери режим off, once или 24h.")
        async with self.lock:
            if mode != "off" and not self.status()["auto_open"]["ready"]:
                raise VdomeError("Для автооткрытия нужны выбранная дверь и подключённый VDome Push.")
            current, expires_at = self.auto_rule()
            if mode != current or mode == "off":
                now = time.time()
                expires_at = now + AUTO_OPEN_WINDOW if mode == "24h" else None
                self.store.put(auto_mode=mode, auto_expires_at=expires_at, armed_at=now if mode != "off" else 0)
            self.store.event("auto_open_setting", mode=mode, expires_at=expires_at, source=source)

    async def set_auto_hangup(self, enabled, source):
        if type(enabled) is not bool:
            raise VdomeError("Поле enabled должно быть true или false.")
        async with self.lock:
            self.store.put(auto_hangup=enabled)
            self.store.event("auto_hangup_setting", enabled=enabled, source=source)

    async def open(self, source, door, deadline=None, call=None, call_session=None, operation=None):
        operation = operation or secrets.token_hex(8)
        self.store.event("open_requested", operation=operation, source=source, call=call,
                         panel=ref(door["intercomId"]), lock=door["lockNumber"])
        try:
            if isinstance(call_session, str) and call_session.strip():
                try:
                    await self.mts(lambda session: session.open_door_for_call(
                        door["intercomId"], call_session, deadline=deadline
                    ))
                except RejectedRequest as error:
                    if error.status not in (400, 404, 405, 409, 422):
                        raise
                    self.store.event("open_call_route_fallback", operation=operation,
                                     http=error.status)
                    await self.mts(lambda session: session.open_door(
                        door["intercomId"], door["lockNumber"], deadline=deadline
                    ))
            else:
                await self.mts(lambda session: session.open_door(
                    door["intercomId"], door["lockNumber"], deadline=deadline
                ))
        except VdomeError as error:
            status = "unknown" if isinstance(error, ConnectionLost) else "rejected"
            self.store.event("open_result", operation=operation, source=source, call=call,
                             result=status, reason=type(error).__name__, http=getattr(error, "status", None))
            raise
        self.store.event("open_result", operation=operation, source=source, call=call, result="accepted")
        return {"operation": operation, "result": "accepted"}

    async def end_call(self, session_id, channel_id, operation, deadline, sip=None, sip_task=None):
        await asyncio.sleep(CALL_END_DELAY)
        valid_session = isinstance(session_id, str) and bool(session_id.strip())
        call = ref(session_id) if valid_session else "-"
        requested_at = time.time()
        async def backend_unwanted(attempt):
            self.store.event("backend_unwanted_requested", operation=operation, call=call,
                             attempt=attempt)
            try:
                await self.mts(lambda session: session.end_call(session_id, deadline=deadline))
            except VdomeError as error:
                status = "unknown" if isinstance(error, ConnectionLost) else "rejected"
                self.store.event("backend_unwanted_result", operation=operation, call=call,
                                 attempt=attempt,
                                 result=status, reason=type(error).__name__,
                                 http=getattr(error, "status", None))
            else:
                self.store.event("backend_unwanted_result", operation=operation, call=call,
                                 attempt=attempt, result="accepted")

        if valid_session:
            await backend_unwanted(1)
        else:
            self.store.event("backend_unwanted_skipped", operation=operation,
                             reason="missing_session_id")

        await asyncio.sleep(SIP_DECLINE_DELAY)
        if valid_session:
            await backend_unwanted(2)
        if sip is not None and sip_task is not None:
            sip.request_decline()
            outcome = await sip_task
            self.store.event("hangup_result", operation=operation, result=(
                "sip_bye_confirmed" if outcome.confirmed else "unconfirmed"
            ), transport="sip", reason=outcome.reason, sip_result=outcome.result)
        else:
            self.store.event("hangup_result", operation=operation, result="unconfirmed",
                             transport="http_only", reason="sip_unavailable")

        if valid_session:
            call_ids = {session_id}
            if isinstance(channel_id, str) and channel_id:
                call_ids.add(channel_id)
            task = asyncio.create_task(self.check_call_end(call_ids, operation, requested_at, self.generation))
            self.call_checks.add(task)
            task.add_done_callback(self.call_checks.discard)

    async def check_call_end(self, call_ids, operation, requested_at, generation):
        reason = "call_not_found"
        for attempt, delay in enumerate(CALL_END_CHECK_DELAYS, 1):
            await asyncio.sleep(delay)
            async with self.lock:
                if generation != self.generation:
                    reason = "session_changed"
                    break
                try:
                    history = await self.mts(lambda session: session.recent_events())
                except VdomeError as error:
                    reason = "history_unavailable"
                    self.store.event("call_end_check_error", operation=operation, attempt=attempt,
                                     reason=type(error).__name__, http=getattr(error, "status", None))
                    if isinstance(error, ReauthRequired):
                        break
                    continue

            payload, candidates = call_history_match(history, call_ids)
            if payload is None:
                reason = "call_not_found"
            else:
                reason = "finished_at_missing"
                finished_at = event_timestamp(payload.get("finishedAt"))
                if finished_at is not None:
                    started_at = event_timestamp(payload.get("createdAt"))
                    status = payload.get("status")
                    if not isinstance(status, str) or not re.fullmatch(r"[A-Za-z_-]{1,32}", status):
                        status = None
                    self.store.event("call_end_observed", operation=operation, result="finished",
                                     finished_at=finished_at, after_unwanted=finished_at >= requested_at,
                                     call_status=status,
                                     duration_seconds=round(finished_at - started_at, 3) if started_at else None,
                                     seconds_since_unwanted=round(finished_at - requested_at, 3))
                    return
            LOG.debug("call_end_check operation=%s attempt=%d result=%s target_calls=%s history_calls=%s",
                      operation, attempt, reason, sorted(map(ref, call_ids)), candidates)
        self.store.event("call_end_observed", operation=operation, result="unconfirmed", reason=reason)

    def on_frame(self, kind):
        self.last_frame = time.time()
        LOG.debug("fcm_frame kind=%s", kind)
        if kind == "Close":
            self.set_fcm("reconnecting")

    def on_push(self, generation, notification, persistent_id, context):
        try:
            self.inbox.put_nowait((generation, notification, persistent_id, context or {}))
        except asyncio.QueueFull:
            LOG.warning("push_dropped reason=inbox_full message=%s", ref(persistent_id))

    async def process_push(self, generation, notification, persistent_id, context):
        data = object_value(notification.get("data", notification))
        sender = context.get("sender")
        message = ref(persistent_id)
        LOG.debug("push_message message=%s sender=%s category=%s fields=%s action=%s",
                  message, ref(sender), ref(context.get("category")), fields(data),
                  "wake_up" if data.get("action") == "wake_up" else "other")
        if data.get("action") != "wake_up":
            return

        caller = object_value(data.get("caller"))
        call = object_value(data.get("call"))
        sip_server = object_value(data.get("sipServer"))
        web_rtc = object_value(data.get("webRTC"))
        panel_id = caller.get("id")
        session_id = call.get("sessionId") or caller.get("sessionId")
        try:
            timestamp = int(data.get("ts", "")) / 1000
        except (ValueError, TypeError, OverflowError):
            timestamp = 0
        self.last_wake_up = time.time()
        if self.mqtt is not None:
            self.mqtt.publish_doorbell(self.last_wake_up)
        age = round(self.last_wake_up - timestamp, 3) if timestamp else None
        self.store.event("wake_up", message=message, panel=ref(panel_id), call=ref(session_id),
                         age_seconds=age, caller_fields=fields(caller), call_fields=fields(call),
                         sip_fields=fields(sip_server), webrtc_fields=fields(web_rtc))

        async with self.lock:
            door = self.store.get("door")
            mode, expires_at = self.auto_rule()
            ready_since = max(self.active_since - 5, self.store.get("armed_at", 0))
            current_age = time.time() - timestamp
            reason = None
            if sender and sender.isdecimal() and sender != self.firebase["messaging_sender_id"]:
                reason = "unexpected_sender"
            elif generation != self.generation or self.fcm_status != "ready":
                reason = "receiver_not_ready"
            elif mode == "off":
                reason = "auto_open_disabled"
            elif not door or panel_id != door["intercomId"]:
                reason = "panel_mismatch"
            elif not timestamp or current_age < -5 or current_age > MAX_CALL_AGE or timestamp < ready_since:
                reason = "missing_or_stale_timestamp"
            else:
                key = digest(f"timestamp:{panel_id}:{timestamp}")
                keys = [key]
                if isinstance(session_id, str) and session_id:
                    keys.append(digest(f"session:{panel_id}:{session_id}"))
                if not self.store.claim_call(keys, consume_once=mode == "once"):
                    reason = "duplicate_call"
            if reason:
                self.store.event("auto_open_skipped", message=message, reason=reason,
                                 configured_panel=ref(door["intercomId"]) if door else "-")
                return

            self.store.event("auto_open_matched", message=message, call=key[:12], mode=mode,
                             consumed=mode == "once")
            deadline = timestamp + MAX_CALL_AGE
            if expires_at is not None:
                deadline = min(deadline, expires_at)
            operation = secrets.token_hex(8)
            sip = None
            sip_task = None
            if self.store.get("auto_hangup", False):
                try:
                    credentials = SipCredentials.from_push(sip_server, web_rtc)
                except SipFailure as error:
                    self.store.event("sip_hangup_unavailable", operation=operation,
                                     reason=error.reason)
                else:
                    sip = SipDecliner(
                        credentials,
                        expires_at=timestamp + MAX_CALL_AGE,
                        event=lambda kind, **details: self.store.event(
                            kind, operation=operation, **details
                        ),
                    )
                    sip_task = asyncio.create_task(sip.run())
                    self.call_checks.add(sip_task)
                    sip_task.add_done_callback(self.call_checks.discard)
            try:
                result = await self.open(
                    "push", door, deadline=deadline, call=key[:12],
                    call_session=session_id, operation=operation,
                )
            except VdomeError:
                if sip is not None:
                    sip.request_stop()
                if sip_task is not None:
                    sip_task.cancel()
                    await asyncio.gather(sip_task, return_exceptions=True)
                return
            if self.store.get("auto_hangup", False):
                task = asyncio.create_task(self.end_call(
                    session_id, call.get("channelId"), result["operation"],
                    timestamp + MAX_CALL_AGE, sip, sip_task,
                ))
                self.call_checks.add(task)
                task.add_done_callback(self.call_checks.discard)

    async def receive_events(self):
        while True:
            event = await self.inbox.get()
            try:
                await self.process_push(*event)
            except Exception as error:
                LOG.error("push_processing_error type=%s", type(error).__name__)
            finally:
                self.inbox.task_done()

    async def request_fcm_registration(self):
        async with self.lock:
            if self.firebase is None:
                raise VdomeError("Добавь параметры Firebase в data/.env и перезапусти сервис.")
            if self.mts_status == "login_required":
                raise ReauthRequired("Сначала подключи учётку через МТС ID.")
            if self.registration_requested or self.registering:
                return
            self.registration_requested = True
            self.generation += 1
            self.set_fcm("connecting")
            self.store.event("push_registration_requested")
            self.restart.set()

    def reuse_fcm_binding(self, credentials, account):
        token = cached_fcm_token(credentials)
        expected = {"account": account, "token": digest(token)}
        saved = self.env.binding()
        if saved == expected:
            return
        legacy = self.env.values().get("VDOME_FCM_LEGACY_SHA256")
        if saved is not None or legacy != expected["token"]:
            raise RegistrationRequired("Сохранённая регистрация FCM не подтверждена для этой учётки.")
        self.env.update(VDOME_FCM_ACCOUNT_SHA256=account, VDOME_FCM_TOKEN_SHA256=expected["token"],
                        VDOME_FCM_LEGACY_SHA256=None)
        self.store.event("push_legacy_binding_adopted")

    def save_fcm_binding(self, credentials, token, account):
        old = None
        with suppress(ValueError):
            old = self.env.blob(FCM)
        changes = {FCM: encode(credentials), FCM_PENDING: None,
                   "VDOME_FCM_ACCOUNT_SHA256": account, "VDOME_FCM_TOKEN_SHA256": digest(token),
                   "VDOME_FCM_LEGACY_SHA256": None}
        if old and old != credentials:
            changes[FCM_PREVIOUS] = encode(old)
        self.env.update(**changes)

    async def run_fcm(self):
        if self.firebase is None:
            return
        resume_pending = True
        while True:
            self.restart.clear()
            if self.mts_status == "login_required":
                self.set_fcm("waiting_for_login")
                await self.restart.wait()
                continue
            receiver = None
            replacing = False
            try:
                generation = self.generation
                requested = self.registration_requested
                replacing = requested or (resume_pending and bool(self.env.values().get(FCM_PENDING)))
                resume_pending = False
                self.registration_requested = False
                self.registering = replacing
                self.set_fcm("connecting")

                async with self.lock:
                    user_id = await self.mts(receiver_user_id)
                account = digest(user_id)
                credentials = None
                if replacing:
                    try:
                        pending = self.env.blob(FCM_PENDING)
                        if isinstance(pending, dict) and pending.get("account") == account:
                            credentials = pending["credentials"]
                            token = cached_fcm_token(credentials)
                            if self.env.binding() == {"account": account, "token": digest(token)}:
                                self.save_fcm_binding(credentials, token, account)
                                credentials = None
                    except (VdomeError, ValueError, KeyError):
                        if not requested:
                            raise
                        credentials = None
                    replacing = requested or credentials is not None
                    self.registering = replacing
                if not replacing:
                    try:
                        credentials = self.env.blob(FCM)
                        self.reuse_fcm_binding(credentials, account)
                    except (VdomeError, ValueError) as error:
                        raise RegistrationRequired(str(error)) from None

                def save_candidate(candidate):
                    self.env.update(**{FCM_PENDING: encode({"account": account, "credentials": candidate})})

                receiver = create_receiver(
                    self.firebase,
                    lambda data, message_id, context, g=generation: self.on_push(g, data, message_id, context),
                    credentials, save_candidate if replacing else None, self.on_frame,
                    capture_dir=self.env.path.parent,
                )
                token = await connect_receiver(receiver, register=replacing and credentials is None)
                async with self.lock:
                    if generation != self.generation:
                        continue
                    if replacing:
                        def bind(session):
                            register_receiver(session, token, self.version, user_id=user_id)
                            self.save_fcm_binding(receiver.credentials, token, account)

                        await self.mts(bind)
                        self.store.event("push_registration_accepted")
                    else:
                        self.store.event("push_registration_reused")
                    self.active_since = time.time()
                    self.set_fcm("ready")
                    self.registering = False

                while receiver.do_listen and not self.restart.is_set():
                    self.set_fcm("ready" if receiver.is_started() else "reconnecting")
                    with suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(self.restart.wait(), timeout=1)
                if not self.restart.is_set():
                    self.store.event("push_disconnected")
            except RegistrationRequired as error:
                self.set_fcm("registration_required")
                self.store.event("push_registration_required", reason=str(error))
            except Exception as error:
                if replacing and self.mts_status != "login_required":
                    self.set_fcm("registration_required")
                else:
                    self.set_fcm("unavailable")
                self.store.event("push_error", reason=type(error).__name__, http=getattr(error, "status", None))
            finally:
                self.registering = False
                if receiver is not None:
                    await receiver.stop()
            if self.fcm_status == "registration_required":
                await self.restart.wait()
                continue
            if not self.restart.is_set():
                self.set_fcm("reconnecting")
                with suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self.restart.wait(), timeout=10)


@web.middleware
async def request_guard(request, handler):
    addon = request.app["addon"]
    access = request_access(addon, request.remote, request.path, request.headers.get("Authorization"))
    if access is None:
        if request.path.startswith("/api/v1/"):
            raise web.HTTPUnauthorized(headers={"WWW-Authenticate": "Bearer"})
        raise web.HTTPForbidden()
    request["source"] = "ha" if access == "api" or request.path.startswith("/api/v1/") else "gui"
    if request.method in ("POST", "PUT"):
        origin = request.headers.get("Origin")
        if origin and access not in ("ingress",) and origin != f"{request.scheme}://{request.host}":
            raise web.HTTPForbidden()
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()

    try:
        return await handler(request)
    except ReauthRequired as error:
        return web.json_response({"error": str(error)}, status=409)
    except ConnectionLost as error:
        return web.json_response({"error": str(error), "result": "unknown"}, status=504)
    except RejectedRequest as error:
        return web.json_response({"error": str(error), "mts_status": error.status}, status=502)
    except (VdomeError, ValueError) as error:
        message = str(error) if isinstance(error, VdomeError) else "Неверный формат JSON."
        return web.json_response({"error": message}, status=400)


def create_app(runtime, *, background=True, addon=None):
    app = web.Application(middlewares=[request_guard], client_max_size=64 * 1024)
    app["addon"] = addon or load_addon_settings(runtime.env.path.parent, runtime.env, {})

    async def workers(_app):
        runtime.mqtt = MqttBridge(runtime)
        tasks = [
            asyncio.create_task(runtime.load_initial_doors()),
            asyncio.create_task(runtime.run_fcm()),
            asyncio.create_task(runtime.receive_events()),
            asyncio.create_task(runtime.mqtt.run()),
        ]
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            checks = tuple(runtime.call_checks)
            for task in checks:
                task.cancel()
            await asyncio.gather(*checks, return_exceptions=True)
            runtime.mqtt = None

    if background:
        app.cleanup_ctx.append(workers)

    async def index(_request):
        return web.FileResponse(STATIC_DIR / "vdome_ui.html", headers={
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'self'",
        })

    async def javascript(_request):
        return web.FileResponse(STATIC_DIR / "vdome_ui.js")

    async def status(_request):
        return web.json_response(runtime.status())

    async def health(_request):
        return web.json_response({"status": "ok"})

    async def api_config(request):
        settings = request.app["addon"]
        if settings.enabled:
            return web.json_response({
                "base_url": settings.api_base_url,
                "authorization": f"Bearer {settings.api_token}",
            })
        return web.json_response({
            "base_url": f"{request.scheme}://{request.host}",
            "authorization": None,
        })

    async def ui_status(_request):
        selected = runtime.store.get("door")
        doors = runtime.store.get("doors", [])
        return web.json_response({**runtime.status(), "choices": [d["name"] for d in doors],
                                  "choice": doors.index(selected) if selected in doors else None,
                                  "events": runtime.store.recent()})

    async def doors(_request):
        door = runtime.status()["door"]
        return web.json_response([door] if door else [])

    async def login(_request):
        raise web.HTTPFound(login_url())

    async def session(request):
        data = await request.json()
        if not isinstance(data, dict):
            raise VdomeError("Вставь JSON с парой токенов.")
        await runtime.import_session(token_pair(data.get("keycloakTokenPair", data)))
        return await ui_status(request)

    async def door(request):
        await runtime.configure_door(object_value(await request.json()).get("index"))
        return await ui_status(request)

    async def open_door(request):
        async with runtime.lock:
            selected = runtime.store.get("door")
            if not selected:
                raise VdomeError("Сначала выбери дверь.")
            return web.json_response(await runtime.open(request["source"], selected))

    async def auto(request):
        data = object_value(await request.json())
        mode = data.get("mode")
        if mode is None and type(data.get("enabled")) is bool:
            mode = "once" if data["enabled"] else "off"
        await runtime.set_auto(mode, request["source"])
        return await status(request)

    async def auto_hangup(request):
        await runtime.set_auto_hangup(object_value(await request.json()).get("enabled"), request["source"])
        return await status(request)

    async def fcm_registration(request):
        await runtime.request_fcm_registration()
        return await status(request)

    async def logs(_request):
        return web.FileResponse(runtime.log_path, headers={
            "Content-Disposition": 'attachment; filename="vdome-diagnostics.log"',
            "Cache-Control": "no-store",
        })

    app.add_routes([
        web.get("/", index), web.get("/healthz", health), web.get("/ui.js", javascript),
        web.get("/ui/status", ui_status), web.get("/ui/api-config", api_config),
        web.get("/ui/login", login), web.get("/ui/log", logs), web.post("/ui/session", session),
        web.put("/ui/door", door), web.post("/ui/open", open_door),
        web.put("/ui/auto-open", auto), web.put("/ui/auto-hangup", auto_hangup),
        web.post("/ui/fcm/register", fcm_registration),
        web.get("/api/v1/status", status), web.get("/api/v1/doors", doors),
        web.post("/api/v1/doors/entrance/open", open_door), web.put("/api/v1/doors/entrance/auto-open", auto),
        web.put("/api/v1/doors/entrance/auto-hangup", auto_hangup),
    ])
    return app


def migrate_secrets(store, env, directory, root=None):
    paths = {
        "FIREBASE": directory / "firebase.json",
        "FCM": directory / "fcm.json",
        "FCM_PREVIOUS": directory / "fcm.previous.json",
        "FCM_PENDING": directory / "fcm.pending.json",
    }
    if root is not None:
        paths.update(SESSION_FILE=root / "vdome_session.json", FCM_FILE=root / ".vdome_fcm_credentials.json")

    with env.session_lock():
        legacy = {name: load_json(path) for name, path in paths.items() if path.is_file()}
        legacy["SESSION_DB"] = store.get("session")
        legacy["BINDING_DB"] = store.get("fcm_binding")
        if not any(value is not None for value in legacy.values()):
            return

        current_session = env.session()
        updates = {}
        if current_session is None and (tokens := legacy["SESSION_DB"] or legacy.get("SESSION_FILE")):
            current_session = token_pair(tokens)
            updates.update(VDOME_ACCESS_TOKEN=current_session["accessToken"],
                           VDOME_REFRESH_TOKEN=current_session["refreshToken"])

        current_firebase = env.firebase()
        if current_firebase is None and legacy.get("FIREBASE"):
            current_firebase = legacy["FIREBASE"]
            updates.update({var: current_firebase["config"][key] for key, var in FIREBASE_KEYS.items()})
            updates["VDOME_APP_VERSION"] = current_firebase["version"]

        current_fcm = env.blob(FCM)
        if current_fcm is None and (credentials := legacy.get("FCM") or legacy.get("FCM_FILE")):
            current_fcm = credentials
            updates[FCM] = encode(credentials)
        for name, key in (("FCM_PREVIOUS", FCM_PREVIOUS), ("FCM_PENDING", FCM_PENDING)):
            if env.blob(key) is None and legacy.get(name) is not None:
                updates[key] = encode(legacy[name])

        if current_fcm and env.binding() is None:
            token_hash = digest(cached_fcm_token(current_fcm))
            binding = legacy["BINDING_DB"]
            if binding and binding.get("token") == token_hash:
                updates.update(VDOME_FCM_ACCOUNT_SHA256=binding["account"], VDOME_FCM_TOKEN_SHA256=token_hash)
            elif not binding and current_fcm == legacy.get("FCM") and current_session == legacy["SESSION_DB"]:
                registered = store.legacy_registration_time()
                if registered is not None and paths["FCM"].stat().st_mtime <= registered:
                    updates["VDOME_FCM_LEGACY_SHA256"] = token_hash

        if updates:
            env.update(**updates)
            written = env.values()
            if any(written.get(key) != value for key, value in updates.items()):
                raise VdomeError("Проверка переноса в .env не прошла.")

        active = {
            "SESSION_DB": env.session(), "SESSION_FILE": env.session(), "FIREBASE": env.firebase(),
            "FCM": env.blob(FCM), "FCM_FILE": env.blob(FCM), "FCM_PREVIOUS": env.blob(FCM_PREVIOUS),
            "FCM_PENDING": env.blob(FCM_PENDING), "BINDING_DB": env.binding(),
        }
        if current_firebase and active["FIREBASE"] != current_firebase:
            raise VdomeError("Проверка переноса Firebase не прошла.")
        backup = {f"VDOME_LEGACY_{name}": encode(value) for name, value in legacy.items()
                  if value is not None and value != active[name]}
        if backup:
            backup_env = EnvFile(directory / ".env.legacy")
            backup_env.update(**backup)
            written = backup_env.values()
            if any(written.get(key) != value for key, value in backup.items()):
                raise VdomeError("Проверка резервной копии токенов не прошла.")
        store.remove_legacy_secrets()
        for path in paths.values():
            path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Локальный сервис VDome")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--import-session", type=Path)
    parser.add_argument("--migrate-secrets", action="store_true")
    args = parser.parse_args()

    os.umask(0o077)
    args.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    env = EnvFile(args.data_dir / ".env")
    store = Store(args.data_dir / "vdome.sqlite3")
    if args.migrate_secrets or not env.path.is_file():
        legacy_root = PROJECT_ROOT if args.data_dir.resolve() == DEFAULT_DATA_DIR.resolve() else None
        migrate_secrets(store, env, args.data_dir, legacy_root)
    if args.migrate_secrets:
        print(f"Локальные реквизиты перенесены в {env.path}.")
        return
    try:
        addon = load_addon_settings(args.data_dir, env)
    except VdomeError as error:
        parser.error(str(error))
    try:
        firebase = env.firebase()
    except ValueError as error:
        parser.error(str(error))

    formatter = logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
    for handler in (logging.StreamHandler(), RotatingFileHandler(
        args.data_dir / "diagnostics.log", maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8",
    )):
        handler.setFormatter(formatter)
        LOG.addHandler(handler)
    LOG.setLevel(getattr(logging, addon.log_level))
    LOG.propagate = False
    logging.getLogger("firebase_messaging").setLevel(logging.CRITICAL + 1)

    if args.import_session is not None and env.session() is None:
        env.save_session(token_pair(load_json(args.import_session)))
    config, version = (firebase["config"], firebase["version"]) if firebase else (None, None)
    runtime = Runtime(store, config, version, args.data_dir, env)
    LOG.info("service_started bind=%s port=%s application_version=%s", args.bind, args.port, version)
    web.run_app(create_app(runtime, addon=addon), host=args.bind, port=args.port, access_log=None)

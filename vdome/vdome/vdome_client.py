"""HTTP client for a resident's VDome account."""

import json
import logging
import secrets
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

GATEWAY = "https://gateway.vdome.mts.ru"
DEVICES = "/vdome-smart-facade/devices/api/v1"
CALLS = "/domofon/api/intercom/v1/calls"
EVENTS = "/vdome-smart-facade/api/v1/event"
FLATS = "/vdome-smart-facade/estate/api/v1/residents/flats"
REFRESH = "/user-service/api/v2/auth/refresh"
LOGGER = logging.getLogger("vdome.mts")


class VdomeError(Exception):
    pass


class RejectedRequest(VdomeError):
    def __init__(self, status):
        self.status = status
        super().__init__(f"VDome ответил HTTP {status}.")


class ConnectionLost(VdomeError):
    pass


class ReauthRequired(VdomeError):
    pass


class CallExpired(VdomeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def login_url():
    query = urlencode({
        "client_id": "VDome",
        "response_type": "code",
        "redirect_uri": f"{GATEWAY}/user-service/api/auth/callback",
        "scope": "account address sso profile openid phone",
        "state": secrets.token_urlsafe(32),
        "prompt": "login",
    })
    return f"https://login.mts.ru/amserver/oauth2/authorize?{query}"


def token_pair(document):
    if isinstance(document, dict):
        keys = ("accessToken", "refreshToken")
        if all(isinstance(document.get(key), str) and document[key].strip() for key in keys):
            return {key: document[key].strip() for key in keys}
    raise VdomeError("Нужны непустые accessToken и refreshToken из keycloakTokenPair.")


def load_session(env):
    try:
        tokens = env.session()
    except ValueError as error:
        raise VdomeError(str(error)) from None
    if tokens is None:
        raise ReauthRequired("Укажи токены МТС в data/.env.")
    return token_pair(tokens)


def request(method, path, *, access_token=None, payload=None, expect_json=True, extra_headers=None):
    request_id = str(uuid4())
    headers = {"Accept": "application/json"}
    if access_token is not None:
        headers.update({
            "Authorization": f"Bearer {access_token}",
            "X-Device-Type": "ANDROID",
            "Request-Id": request_id,
        })
    if extra_headers:
        for name, value in extra_headers.items():
            if name != "X-Call-Session-ID" or not isinstance(value, str) or not value or len(value) > 512:
                raise VdomeError("Некорректный заголовок запроса VDome.")
            if any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise VdomeError("Некорректный заголовок запроса VDome.")
            headers[name] = value
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    req = Request(GATEWAY + path, method=method, headers=headers, data=data)
    route = path.partition("?")[0]
    if "/intercoms/" in route:
        suffix = "/lock" if route.endswith("/lock") else "/lock/{number}"
        route = f"{DEVICES}/intercoms/{{panel}}{suffix}"
    elif route.startswith(CALLS + "/"):
        route = f"{CALLS}/{{session}}/action/unwanted"
    elif "/users/" in route and not route.endswith("/self"):
        route = "/domofon/api/security/v1/users/{user}"
    started = time.monotonic()
    LOGGER.debug("request id=%s method=%s route=%s", request_id, method, route)
    try:
        with build_opener(NoRedirect()).open(req, timeout=8) as response:
            LOGGER.info("response id=%s status=%s elapsed_ms=%d", request_id,
                        response.status, (time.monotonic() - started) * 1000)
            if expect_json:
                return json.load(response)
    except HTTPError as error:
        LOGGER.warning("response id=%s status=%s elapsed_ms=%d", request_id,
                       error.code, (time.monotonic() - started) * 1000)
        error.close()
        raise RejectedRequest(error.code) from None
    except OSError as error:
        LOGGER.warning("transport_error id=%s type=%s elapsed_ms=%d", request_id,
                       type(error).__name__, (time.monotonic() - started) * 1000)
        raise ConnectionLost("VDome не ответил. Проверь соединение с МТС.") from None
    except (UnicodeError, json.JSONDecodeError):
        LOGGER.warning("invalid_json id=%s", request_id)
        raise VdomeError("VDome вернул ответ в неожиданном формате.") from None
    return None


class VdomeSession:
    def __init__(self, tokens, *, persist):
        self.tokens = tokens
        self.persist = persist

    def call(self, method, path, *, payload=None, expect_json=True, deadline=None, extra_headers=None):
        if deadline is not None and time.time() >= deadline:
            raise CallExpired("Время автооткрытия по этому звонку истекло.")
        try:
            return request(
                method, path, access_token=self.tokens["accessToken"],
                payload=payload, expect_json=expect_json, extra_headers=extra_headers,
            )
        except RejectedRequest as error:
            if error.status != 401:
                raise

        try:
            new_tokens = token_pair(request("PUT", REFRESH, payload={
                "refreshToken": self.tokens["refreshToken"],
            }))
        except RejectedRequest as error:
            if error.status in (400, 401, 403):
                raise ReauthRequired(f"VDome отклонил обновление сессии (HTTP {error.status}). "
                                     "Войди через МТС ID и замени пару токенов.") from None
            raise
        self.persist(new_tokens)
        self.tokens = new_tokens
        LOGGER.info("session_refreshed")
        if deadline is not None and time.time() >= deadline:
            raise CallExpired("Время автооткрытия по этому звонку истекло.")
        return request(
            method, path, access_token=self.tokens["accessToken"],
            payload=payload, expect_json=expect_json, extra_headers=extra_headers,
        )

    def list_doors(self):
        flats = self.call("GET", FLATS)
        flat_ids = dict.fromkeys(part["id"] for group in flats for part in group["parts"])
        for flat_id in flat_ids:
            page = 0
            while True:
                query = urlencode({
                    "flatId": flat_id, "category": "accessPoint", "page": page,
                    "size": 10, "sort": "name,asc",
                })
                result = self.call("GET", f"{DEVICES}/accessPoints?{query}")
                for panel in result["content"]:
                    for lock in panel["locks"]:
                        yield {
                            "name": lock.get("name") or panel.get("name"),
                            "intercomId": panel["id"],
                            "lockNumber": lock["number"],
                        }
                page += 1
                if result.get("last") or page >= result.get("totalPages", page):
                    break

    def open_door(self, intercom_id, lock_number, *, deadline=None):
        if intercom_id in ("", ".", ".."):
            raise VdomeError("Укажи intercomId из списка дверей.")
        panel = quote(intercom_id, safe="")
        self.call(
            "POST", f"{DEVICES}/intercoms/{panel}/lock/{lock_number}",
            payload={"action": "open"}, expect_json=False, deadline=deadline,
        )

    def open_door_for_call(self, intercom_id, session_id, *, deadline=None):
        if intercom_id in ("", ".", ".."):
            raise VdomeError("Укажи intercomId из списка дверей.")
        if not isinstance(session_id, str) or not session_id.strip():
            raise VdomeError("Отсутствует ID сессии звонка.")
        panel = quote(intercom_id, safe="")
        self.call(
            "POST", f"{DEVICES}/intercoms/{panel}/lock",
            payload={"action": "open"}, expect_json=False, deadline=deadline,
            extra_headers={"X-Call-Session-ID": session_id},
        )

    def end_call(self, session_id, *, deadline=None):
        if session_id in ("", ".", ".."):
            raise VdomeError("Отсутствует ID сессии звонка.")
        session = quote(session_id, safe="")
        self.call("POST", f"{CALLS}/{session}/action/unwanted", expect_json=False, deadline=deadline)

    def recent_events(self):
        return self.call("GET", f"{EVENTS}?page=0&size=10")

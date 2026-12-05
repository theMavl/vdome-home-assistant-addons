"""Minimal SIP-over-WebSocket user agent used to end VDome calls.

The VDome push contains short-lived SIP credentials.  This module deliberately
implements only the transaction subset needed by the service: REGISTER,
incoming INVITE, a no-media 200 answer, ACK, BYE and CANCEL.  A real WebRTC
answer is generated so the SIP server accepts the dialog, but every transceiver
is inactive and no local media track is attached before the dialog is ended.
"""

import asyncio
import hashlib
import re
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit


DEFAULT_WEBSOCKET = "wss://webrtc.domofon.mts.ru/ws"
MAX_SIP_MESSAGE = 64 * 1024
REGISTER_EXPIRES = 600
ACK_TIMEOUT = 5
BYE_TIMEOUT = 5
SIP_USER_AGENT = "mts-ndv-ua/sip/android/1.0"


class SipFailure(Exception):
    """A safe, non-secret reason why the narrow SIP flow could not continue."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _clean(value, name, *, maximum=512):
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise SipFailure(f"invalid_{name}")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise SipFailure(f"invalid_{name}")
    return value


def _mapping(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        import json

        try:
            parsed = json.loads(value)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def normalize_websocket(value):
    value = value or DEFAULT_WEBSOCKET
    value = _clean(value, "websocket", maximum=2048)
    parsed = urlsplit(value)
    scheme = {"https": "wss", "http": "ws"}.get(parsed.scheme.lower(), parsed.scheme.lower())
    hostname = (parsed.hostname or "").lower()
    if scheme != "wss" or not hostname:
        raise SipFailure("invalid_websocket")
    if hostname != "webrtc.domofon.mts.ru" and not hostname.endswith(".domofon.mts.ru"):
        raise SipFailure("unexpected_websocket_host")
    if parsed.username or parsed.password or parsed.fragment or parsed.query:
        raise SipFailure("invalid_websocket")
    path = parsed.path or "/ws"
    return urlunsplit((scheme, parsed.netloc, path, "", ""))


def normalize_domain(value):
    value = _clean(value, "domain", maximum=255)
    parsed = urlsplit("//" + value)
    if (not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("",)
            or parsed.query or parsed.fragment):
        raise SipFailure("invalid_domain")
    try:
        parsed.port
    except ValueError:
        raise SipFailure("invalid_domain") from None
    return value


@dataclass(frozen=True)
class SipCredentials:
    username: str
    password: str = field(repr=False)
    domain: str
    websocket: str

    @classmethod
    def from_push(cls, sip_server, web_rtc):
        sip_server = _mapping(sip_server)
        web_rtc = _mapping(web_rtc)
        username = _clean(sip_server.get("sip"), "username", maximum=256)
        if any(char in username for char in "@<>") or any(char.isspace() for char in username):
            raise SipFailure("invalid_username")
        password = _clean(sip_server.get("secret"), "password", maximum=1024)
        domain = normalize_domain(sip_server.get("ip"))
        websocket = normalize_websocket(web_rtc.get("ws"))
        return cls(username, password, domain, websocket)


_COMPACT_HEADERS = {
    "via": "v",
    "from": "f",
    "to": "t",
    "call-id": "i",
    "contact": "m",
    "content-length": "l",
    "content-type": "c",
}


@dataclass(frozen=True)
class SipMessage:
    start_line: str
    headers: tuple
    body: str = ""

    def values(self, name):
        names = {name.lower(), _COMPACT_HEADERS.get(name.lower())}
        return [value for key, value in self.headers if key.lower() in names]

    def value(self, name, default=None):
        values = self.values(name)
        return values[0] if values else default

    @property
    def method(self):
        if self.start_line.startswith("SIP/2.0 "):
            return None
        return self.start_line.partition(" ")[0].upper()

    @property
    def status(self):
        if not self.start_line.startswith("SIP/2.0 "):
            return None
        try:
            return int(self.start_line.split(" ", 2)[1])
        except (ValueError, IndexError):
            return None


def parse_message(raw):
    if not isinstance(raw, str) or len(raw.encode("utf-8", errors="ignore")) > MAX_SIP_MESSAGE:
        raise SipFailure("invalid_message")
    if "\r\n\r\n" in raw:
        head, body = raw.split("\r\n\r\n", 1)
        has_body_separator = True
    elif "\n\n" in raw:
        head, body = raw.split("\n\n", 1)
        has_body_separator = True
    else:
        head, body = raw, ""
        has_body_separator = False
    lines = head.replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].strip():
        raise SipFailure("invalid_message")
    unfolded = []
    for line in lines[1:]:
        if line.startswith((" ", "\t")) and unfolded:
            key, value = unfolded[-1]
            unfolded[-1] = (key, value + " " + line.strip())
            continue
        key, colon, value = line.partition(":")
        if not colon or not key.strip():
            raise SipFailure("invalid_message")
        unfolded.append((key.strip(), value.strip()))
    content_length = next(
        (value for key, value in unfolded if key.lower() in ("content-length", "l")), "0"
    )
    try:
        length = int(content_length)
    except ValueError:
        raise SipFailure("invalid_message") from None
    if length < 0 or length > MAX_SIP_MESSAGE:
        raise SipFailure("invalid_message")
    body_bytes = body.encode("utf-8")
    if length and (not has_body_separator or len(body_bytes) < length):
        raise SipFailure("incomplete_message")
    try:
        parsed_body = body_bytes[:length].decode("utf-8") if length else ""
    except UnicodeError:
        raise SipFailure("invalid_message") from None
    return SipMessage(lines[0].strip(), tuple(unfolded), parsed_body)


def _token(length=20):
    return secrets.token_hex((length + 1) // 2)[:length]


def _quote_digest(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_digest_challenge(value):
    if not isinstance(value, str) or not value.lower().startswith("digest "):
        raise SipFailure("unsupported_auth")
    result = {}
    text = value[7:]
    for match in re.finditer(r"(?:^|,)\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:\"((?:\\.|[^\"])*)\"|([^,\s]+))", text):
        key = match.group(1).lower()
        quoted = match.group(2)
        result[key] = re.sub(r"\\(.)", r"\1", quoted) if quoted is not None else match.group(3)
    if not result.get("realm") or not result.get("nonce"):
        raise SipFailure("invalid_auth_challenge")
    return result


def digest_authorization(challenge, username, password, method, uri, nonce_count):
    algorithm = challenge.get("algorithm", "MD5")
    normalized = algorithm.upper()
    base_algorithm = normalized.removesuffix("-SESS")
    hash_function = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}.get(base_algorithm)
    if hash_function is None:
        raise SipFailure("unsupported_auth_algorithm")

    def hashed(value):
        return hash_function(value.encode()).hexdigest()

    realm = challenge["realm"]
    nonce = challenge["nonce"]
    cnonce = _token(16)
    ha1 = hashed(f"{username}:{realm}:{password}")
    if normalized.endswith("-SESS"):
        ha1 = hashed(f"{ha1}:{nonce}:{cnonce}")
    ha2 = hashed(f"{method}:{uri}")
    qops = [item.strip().lower() for item in challenge.get("qop", "").split(",") if item.strip()]
    qop = "auth" if "auth" in qops else None
    nc = f"{nonce_count:08x}"
    response = hashed(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}") if qop else hashed(
        f"{ha1}:{nonce}:{ha2}"
    )
    values = [
        f"username={_quote_digest(username)}",
        f"realm={_quote_digest(realm)}",
        f"nonce={_quote_digest(nonce)}",
        f"uri={_quote_digest(uri)}",
        f"response={_quote_digest(response)}",
        f"algorithm={algorithm}",
    ]
    if challenge.get("opaque") is not None:
        values.append(f"opaque={_quote_digest(challenge['opaque'])}")
    if qop:
        values.extend((f"qop={qop}", f"nc={nc}", f"cnonce={_quote_digest(cnonce)}"))
    return "Digest " + ", ".join(values)


def _with_tag(value, tag):
    if not re.search(r"(?:^|;)\s*tag=", value, re.IGNORECASE):
        return value + f";tag={tag}"
    return value


def build_response(request, code, reason, *, to_tag, contact=None, body="",
                   content_type=None):
    required = ("Via", "From", "To", "Call-ID", "CSeq")
    if any(not request.values(name) for name in required):
        raise SipFailure("invalid_request")
    lines = [f"SIP/2.0 {code} {reason}"]
    lines.extend(f"Via: {value}" for value in request.values("Via"))
    lines.append("Max-Forwards: 70")
    lines.append(f"From: {request.value('From')}")
    to_value = _with_tag(request.value("To"), to_tag)
    lines.extend((f"To: {to_value}", f"CSeq: {request.value('CSeq')}",
                  f"Call-ID: {request.value('Call-ID')}"))
    if contact:
        lines.append(f"Contact: <{contact}>")
    lines.append("Expires: 600")
    if code == 180:
        lines.append("Allow: ACK, INVITE, BYE, OPTIONS, CANCEL")
    if body and not content_type:
        raise SipFailure("missing_content_type")
    if content_type:
        lines.append(f"Content-Type: {content_type}")
    lines.extend((f"User-Agent: {SIP_USER_AGENT}",
                  f"Content-Length: {len(body.encode('utf-8'))}", "", body))
    return "\r\n".join(lines)


async def create_inactive_webrtc_answer(offer):
    """Create an ICE/DTLS-capable SDP answer without attaching media tracks."""
    if not isinstance(offer, str) or not offer:
        raise SipFailure("missing_sdp_offer")
    try:
        from aiortc import (
            RTCConfiguration,
            RTCPeerConnection,
            RTCSessionDescription,
        )
    except ImportError:
        raise SipFailure("webrtc_unavailable") from None

    peer = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    try:
        await peer.setRemoteDescription(RTCSessionDescription(sdp=offer, type="offer"))
        transceivers = peer.getTransceivers()
        if not transceivers:
            raise SipFailure("invalid_sdp_offer")
        for transceiver in transceivers:
            transceiver.direction = "inactive"
        answer = await peer.createAnswer()
        await peer.setLocalDescription(answer)
        local = peer.localDescription
        if local is None or not local.sdp:
            raise SipFailure("webrtc_answer_failed")
        return peer, local.sdp
    except SipFailure:
        await peer.close()
        raise
    except Exception:
        await peer.close()
        raise SipFailure("webrtc_answer_failed") from None


def _header_uri(value):
    if not isinstance(value, str):
        return None
    match = re.search(r"<\s*([^>\s]+)\s*>", value)
    uri = match.group(1) if match else value.split(";", 1)[0].strip()
    if not uri.lower().startswith(("sip:", "sips:")):
        return None
    try:
        return _clean(uri, "sip_uri", maximum=1024)
    except SipFailure:
        return None


def build_bye(invite, *, account_uri, contact, contact_domain, to_tag, cseq=1):
    required = ("Via", "From", "To", "Call-ID", "CSeq")
    if any(not invite.values(name) for name in required):
        raise SipFailure("invalid_request")
    remote_target = _header_uri(invite.value("Contact")) or account_uri
    branch = "z9hG4bK" + _token(18)
    lines = [
        f"BYE {remote_target} SIP/2.0",
        f"Via: SIP/2.0/WSS {contact_domain};branch={branch};rport",
        "Max-Forwards: 70",
    ]
    lines.extend(f"Route: {_clean(value, 'route', maximum=2048)}"
                 for value in invite.values("Record-Route"))
    lines.extend([
        f"From: {_with_tag(invite.value('To'), to_tag)}",
        f"To: {invite.value('From')}",
        f"Contact: <{contact}>",
        f"CSeq: {cseq} BYE",
        f"Call-ID: {invite.value('Call-ID')}",
        f"User-Agent: {SIP_USER_AGENT}",
        "Content-Length: 0",
        "",
        "",
    ])
    return "\r\n".join(lines)


@dataclass(frozen=True)
class SipOutcome:
    result: str
    confirmed: bool
    reason: str | None = None


class SipDecliner:
    """Register a temporary contact, answer one INVITE, then end it with BYE."""

    def __init__(self, credentials, *, expires_at, event=None):
        self.credentials = credentials
        self.expires_at = expires_at
        self.event = event or (lambda _kind, **_details: None)
        self.decline_requested = asyncio.Event()
        self.stop_requested = asyncio.Event()
        self.session = None
        self.ws = None
        self.registered = False
        self.challenge = None
        self.auth_header = "Authorization"
        self.nonce_count = 0
        self.cseq = 0
        self.registration_call_id = f"{_token()}@vdome.invalid"
        self.from_tag = _token(12)
        self.to_tag = _token(12)
        self.contact_id = _token(10)
        self.contact_domain = f"{_token(12)}.invalid"
        self.early_requests = []

    @property
    def account_uri(self):
        return f"sip:{self.credentials.username}@{self.credentials.domain}"

    @property
    def registrar_uri(self):
        return f"sip:{self.credentials.domain}"

    @property
    def contact_uri(self):
        return f"sip:{self.contact_id}@{self.contact_domain};transport=ws"

    def request_decline(self):
        self.decline_requested.set()

    def request_stop(self):
        self.stop_requested.set()

    def _emit(self, kind, **details):
        self.event(kind, **details)

    async def _open_websocket(self):
        try:
            import aiohttp
        except ImportError:
            raise SipFailure("aiohttp_unavailable") from None
        self.session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None))
        try:
            self.ws = await self.session.ws_connect(
                self.credentials.websocket,
                protocols=("sip",),
                origin="",
                timeout=8,
                heartbeat=15,
                autoping=True,
                max_msg_size=MAX_SIP_MESSAGE,
            )
        except Exception:
            raise SipFailure("websocket_connect_failed") from None
        if getattr(self.ws, "protocol", "sip") not in (None, "sip"):
            raise SipFailure("websocket_protocol_mismatch")

    async def _send(self, message):
        try:
            await self.ws.send_str(message)
        except Exception:
            raise SipFailure("websocket_send_failed") from None

    async def _receive_raw(self, timeout):
        try:
            frame = await asyncio.wait_for(self.ws.receive(), timeout=max(0.01, timeout))
        except TimeoutError:
            raise
        except Exception:
            raise SipFailure("websocket_receive_failed") from None
        kind = getattr(getattr(frame, "type", None), "name", str(getattr(frame, "type", "")))
        if kind in ("TEXT", "1"):
            return frame.data
        if kind in ("BINARY", "2"):
            try:
                return frame.data.decode("utf-8")
            except UnicodeError:
                raise SipFailure("invalid_message") from None
        if kind in ("CLOSE", "CLOSED", "CLOSING", "ERROR", "8", "257", "258"):
            raise SipFailure("websocket_closed")
        return ""

    async def _receive_message(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            raw = await self._receive_raw(deadline - time.monotonic())
            if raw in ("\r\n", "\r\n\r\n", "\n", "\n\n"):
                await self._send("\r\n")
                continue
            if not raw:
                if time.monotonic() >= deadline:
                    raise TimeoutError
                continue
            return parse_message(raw)

    def _register_message(self, expires, challenge=None, auth_header="Authorization"):
        self.cseq += 1
        branch = "z9hG4bK" + _token(18)
        lines = [
            f"REGISTER {self.registrar_uri} SIP/2.0",
            f"Via: SIP/2.0/WSS {self.contact_domain};branch={branch};rport",
            "Max-Forwards: 70",
            f"From: <{self.account_uri}>;tag={self.from_tag}",
            f"To: <{self.account_uri}>",
            f"Call-ID: {self.registration_call_id}",
            f"CSeq: {self.cseq} REGISTER",
            f"Contact: <{self.contact_uri}>;expires={expires}",
            f"Expires: {expires}",
            f"User-Agent: {SIP_USER_AGENT}",
        ]
        if challenge is not None:
            self.nonce_count += 1
            lines.append(f"{auth_header}: " + digest_authorization(
                challenge, self.credentials.username, self.credentials.password,
                "REGISTER", self.registrar_uri, self.nonce_count,
            ))
        lines.extend(("Content-Length: 0", "", ""))
        return "\r\n".join(lines), self.cseq

    async def _registration_response(self, cseq, timeout):
        deadline = time.monotonic() + timeout
        while True:
            message = await self._receive_message(deadline - time.monotonic())
            if message.method:
                if message.method == "OPTIONS":
                    await self._send(build_response(
                        message, 405, "Method Not Allowed", to_tag=self.to_tag,
                        contact=self.contact_uri,
                    ))
                else:
                    self.early_requests.append(message)
                continue
            if message.value("Call-ID") != self.registration_call_id:
                continue
            if message.value("CSeq", "").strip().upper() != f"{cseq} REGISTER":
                continue
            return message

    async def _register(self):
        message, cseq = self._register_message(REGISTER_EXPIRES)
        await self._send(message)
        response = await self._registration_response(cseq, 8)
        if response.status in (401, 407):
            challenge_header = "WWW-Authenticate" if response.status == 401 else "Proxy-Authenticate"
            value = response.value(challenge_header)
            self.challenge = parse_digest_challenge(value)
            self.auth_header = "Authorization" if response.status == 401 else "Proxy-Authorization"
            message, cseq = self._register_message(
                REGISTER_EXPIRES, self.challenge, self.auth_header
            )
            await self._send(message)
            response = await self._registration_response(cseq, 8)
        if response.status != 200:
            raise SipFailure("registration_rejected")
        self.registered = True

    async def _unregister(self):
        if not self.registered or self.ws is None or getattr(self.ws, "closed", False):
            return
        try:
            message, cseq = self._register_message(0, self.challenge, self.auth_header)
            await self._send(message)
            await self._registration_response(cseq, 1.5)
        except (SipFailure, TimeoutError):
            pass
        self.registered = False

    async def _next_request(self, deadline):
        while time.time() < deadline:
            if self.stop_requested.is_set():
                raise SipFailure("stopped")
            if self.early_requests:
                message = self.early_requests.pop(0)
            else:
                try:
                    message = await self._receive_message(min(0.25, deadline - time.time()))
                except TimeoutError:
                    continue
            if message.method == "OPTIONS":
                await self._send(build_response(
                    message, 405, "Method Not Allowed", to_tag=self.to_tag,
                    contact=self.contact_uri,
                ))
                continue
            if message.method:
                return message
        raise SipFailure("invite_timeout")

    def _call_ref(self, message):
        value = message.value("Call-ID", "")
        return hashlib.sha256(value.encode()).hexdigest()[:12] if value else "-"

    async def _wait_for_invite(self):
        while True:
            deadline = self.expires_at
            try:
                message = await self._next_request(min(deadline, time.time() + 0.25))
            except SipFailure as error:
                if error.reason == "invite_timeout" and time.time() < deadline:
                    continue
                raise
            if message.method == "INVITE":
                return message
            if message.method == "CANCEL":
                await self._send(build_response(message, 481, "Call/Transaction Does Not Exist",
                                                to_tag=self.to_tag, contact=self.contact_uri))

    async def _remote_cancel(self, cancel, invite, call_ref):
        await self._send(build_response(cancel, 200, "OK", to_tag=self.to_tag,
                                        contact=self.contact_uri))
        await self._send(build_response(invite, 487, "Request Cancelled", to_tag=self.to_tag,
                                        contact=self.contact_uri))
        self._emit("sip_remote_cancel", call=call_ref, result="confirmed")
        return SipOutcome("remote_cancel", True)

    async def _wait_answer_ack(self, invite, call_ref, answer):
        invite_cseq = invite.value("CSeq", "").partition(" ")[0]
        deadline = time.time() + ACK_TIMEOUT
        while time.time() < deadline:
            try:
                message = await self._next_request(deadline)
            except SipFailure as error:
                if error.reason == "invite_timeout":
                    break
                raise
            if message.value("Call-ID") != invite.value("Call-ID"):
                continue
            if message.method == "ACK" and message.value("CSeq", "").partition(" ")[0] == invite_cseq:
                self._emit("sip_answer_acknowledged", call=call_ref, result="ack")
                return True
            if message.method == "INVITE":
                await self._send(answer)
            elif message.method == "CANCEL":
                await self._send(build_response(message, 481, "Call/Transaction Does Not Exist",
                                                to_tag=self.to_tag,
                                                contact=self.contact_uri))
        self._emit("sip_answer_unconfirmed", call=call_ref, reason="ack_timeout")
        return False

    async def _wait_bye_result(self, invite, call_ref, bye_cseq):
        deadline = time.time() + BYE_TIMEOUT
        while time.time() < deadline:
            try:
                message = await self._receive_message(deadline - time.time())
            except TimeoutError:
                break
            if message.value("Call-ID") != invite.value("Call-ID"):
                continue
            if message.status is not None and message.value("CSeq", "").strip().upper() == f"{bye_cseq} BYE":
                ended = 200 <= message.status < 300 or message.status == 481
                self._emit("sip_bye_result", call=call_ref, status=message.status,
                           result="ended" if ended else "rejected")
                return SipOutcome("answered_and_ended", ended,
                                  None if ended else "bye_rejected")
            if message.method == "BYE":
                await self._send(build_response(message, 200, "OK", to_tag=self.to_tag,
                                                contact=self.contact_uri))
                self._emit("sip_bye_result", call=call_ref, status=200, result="remote_bye")
                return SipOutcome("answered_and_ended", True)
        self._emit("sip_bye_result", call=call_ref, result="unconfirmed",
                   reason="bye_timeout")
        return SipOutcome("answered_and_ended", False, "bye_timeout")

    async def _handle_invite(self, invite):
        call_ref = self._call_ref(invite)
        self._emit("sip_invite_received", call=call_ref)
        await self._send(build_response(invite, 180, "Ringing", to_tag=self.to_tag,
                                        contact=self.contact_uri))
        self._emit("sip_ringing_sent", call=call_ref)
        while time.time() < self.expires_at:
            if self.stop_requested.is_set():
                raise SipFailure("stopped")
            if self.decline_requested.is_set():
                if invite.value("Content-Type", "").split(";", 1)[0].strip().lower() != "application/sdp":
                    raise SipFailure("missing_sdp_offer")
                peer, sdp_answer = await create_inactive_webrtc_answer(invite.body)
                try:
                    answer = build_response(
                        invite, 200, "OK", to_tag=self.to_tag, contact=self.contact_uri,
                        body=sdp_answer, content_type="application/sdp",
                    )
                    await self._send(answer)
                    self._emit(
                        "sip_answer_sent", call=call_ref, code=200,
                        media="inactive", transport="ice_dtls",
                    )
                    if not await self._wait_answer_ack(invite, call_ref, answer):
                        return SipOutcome("answered", False, "ack_timeout")
                    bye_cseq = 1
                    await self._send(build_bye(
                        invite,
                        account_uri=self.account_uri,
                        contact=self.contact_uri,
                        contact_domain=self.contact_domain,
                        to_tag=self.to_tag,
                        cseq=bye_cseq,
                    ))
                    self._emit("sip_bye_sent", call=call_ref)
                    return await self._wait_bye_result(invite, call_ref, bye_cseq)
                finally:
                    await peer.close()
            try:
                message = await self._receive_message(min(0.25, self.expires_at - time.time()))
            except TimeoutError:
                continue
            if message.method == "CANCEL" and message.value("Call-ID") == invite.value("Call-ID"):
                return await self._remote_cancel(message, invite, call_ref)
            if message.method == "INVITE" and message.value("Call-ID") == invite.value("Call-ID"):
                await self._send(build_response(message, 180, "Ringing", to_tag=self.to_tag,
                                                contact=self.contact_uri))
            elif message.method == "OPTIONS":
                await self._send(build_response(message, 405, "Method Not Allowed",
                                                to_tag=self.to_tag,
                                                contact=self.contact_uri))
        raise SipFailure("call_expired")

    async def run(self):
        try:
            self._emit("sip_connecting")
            await self._open_websocket()
            await self._register()
            self._emit("sip_registered")
            invite = await self._wait_for_invite()
            return await self._handle_invite(invite)
        except SipFailure as error:
            if error.reason != "stopped":
                self._emit("sip_hangup_unavailable", reason=error.reason)
            return SipOutcome("unavailable", False, error.reason)
        except TimeoutError:
            self._emit("sip_hangup_unavailable", reason="timeout")
            return SipOutcome("unavailable", False, "timeout")
        finally:
            await self._unregister()
            if self.ws is not None and not getattr(self.ws, "closed", False):
                try:
                    await self.ws.close(code=1000, message=b"done")
                except Exception:
                    pass
            if self.session is not None:
                await self.session.close()

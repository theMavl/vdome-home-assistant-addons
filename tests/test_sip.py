import asyncio
import hashlib
import importlib.util
import sys
import time
import types
import unittest
from unittest.mock import patch

from vdome.vdome_sip import (
    SipCredentials,
    SipDecliner,
    SipFailure,
    build_bye,
    build_response,
    create_inactive_webrtc_answer,
    digest_authorization,
    parse_digest_challenge,
    parse_message,
)


class SipParsingTests(unittest.TestCase):
    def test_push_credentials_are_normalized_without_exposing_password(self):
        credentials = SipCredentials.from_push(
            '{"sip":"alice","secret":"hidden","ip":"sip.example.net:5061"}',
            '{"ws":"https://webrtc.domofon.mts.ru/ws"}',
        )
        self.assertEqual("alice", credentials.username)
        self.assertEqual("sip.example.net:5061", credentials.domain)
        self.assertEqual("wss://webrtc.domofon.mts.ru/ws", credentials.websocket)
        self.assertNotIn("hidden", repr(credentials))

    def test_untrusted_websocket_host_is_rejected(self):
        with self.assertRaises(SipFailure) as raised:
            SipCredentials.from_push(
                {"sip": "alice", "secret": "hidden", "ip": "sip.example.net"},
                {"ws": "wss://example.net/ws"},
            )
        self.assertEqual("unexpected_websocket_host", raised.exception.reason)

    def test_message_parser_supports_compact_headers_and_body(self):
        message = parse_message(
            "INVITE sip:a@example SIP/2.0\r\n"
            "v: SIP/2.0/WSS proxy;branch=z9\r\n"
            "f: <sip:b@example>;tag=x\r\n"
            "t: <sip:a@example>\r\n"
            "i: call-1\r\n"
            "CSeq: 1 INVITE\r\n"
            "l: 4\r\n\r\ntest"
        )
        self.assertEqual("INVITE", message.method)
        self.assertEqual("call-1", message.value("Call-ID"))
        self.assertEqual("test", message.body)

    def test_sdp_content_length_keeps_crlf_body_octets(self):
        body = "v=0\r\ns=Вход\r\nt=0 0\r\n"
        message = parse_message(
            "INVITE sip:a@example SIP/2.0\r\n"
            "Via: SIP/2.0/WSS proxy;branch=z9\r\n"
            "From: <sip:b@example>;tag=x\r\n"
            "To: <sip:a@example>\r\n"
            "Call-ID: call-sdp\r\n"
            "CSeq: 2 INVITE\r\n"
            "Content-Type: application/sdp\r\n"
            f"Content-Length: {len(body.encode('utf-8'))}\r\n\r\n"
            + body
        )
        self.assertEqual(body, message.body)

    def test_digest_without_qop_matches_rfc_formula(self):
        challenge = parse_digest_challenge('Digest realm="door", nonce="abc", algorithm=MD5')
        header = digest_authorization(challenge, "alice", "secret", "REGISTER", "sip:door", 1)
        ha1 = hashlib.md5(b"alice:door:secret").hexdigest()
        ha2 = hashlib.md5(b"REGISTER:sip:door").hexdigest()
        expected = hashlib.md5(f"{ha1}:abc:{ha2}".encode()).hexdigest()
        self.assertIn(f'response="{expected}"', header)

    def test_global_decline_preserves_transaction_headers_and_adds_to_tag(self):
        invite = parse_message(
            "INVITE sip:a@example SIP/2.0\r\n"
            "Via: SIP/2.0/WSS first;branch=z9\r\n"
            "Via: SIP/2.0/WSS second;branch=z8\r\n"
            "From: <sip:b@example>;tag=from\r\n"
            "To: <sip:a@example>\r\n"
            "Call-ID: call-1\r\nCSeq: 7 INVITE\r\nContent-Length: 0\r\n\r\n"
        )
        response = build_response(
            invite, 600, "Busy Everywhere", to_tag="local", contact="sip:x@invalid;transport=ws"
        )
        self.assertTrue(response.startswith("SIP/2.0 600 Busy Everywhere\r\n"))
        self.assertEqual(2, response.count("Via:"))
        self.assertIn("To: <sip:a@example>;tag=local", response)
        self.assertIn("CSeq: 7 INVITE", response)
        self.assertNotIn("Allow:", response)

    def test_bye_uses_confirmed_dialog_target_route_and_new_branch(self):
        invite = parse_message(
            "INVITE sip:a@example SIP/2.0\r\n"
            "Via: SIP/2.0/WSS proxy;branch=z9hG4bK-call;rport\r\n"
            "From: <sip:panel@door>;tag=remote\r\n"
            "To: <sip:alice@door>\r\n"
            "Contact: <sip:panel@remote.example;transport=ws>\r\n"
            "Record-Route: <sip:proxy@door;lr>\r\n"
            "Call-ID: call-1\r\nCSeq: 7 INVITE\r\nContent-Length: 0\r\n\r\n"
        )
        bye = build_bye(
            invite,
            account_uri="sip:alice@door",
            contact="sip:x@invalid;transport=ws",
            contact_domain="local.invalid",
            to_tag="local",
        )
        self.assertTrue(bye.startswith("BYE sip:panel@remote.example;transport=ws SIP/2.0\r\n"))
        self.assertRegex(bye, r"Via: SIP/2.0/WSS local\.invalid;branch=z9hG4bK[0-9a-f]+;rport")
        self.assertNotIn("branch=z9hG4bK-call", bye)
        self.assertIn("Route: <sip:proxy@door;lr>", bye)
        self.assertIn("From: <sip:alice@door>;tag=local", bye)
        self.assertIn("To: <sip:panel@door>;tag=remote", bye)
        self.assertIn("CSeq: 1 BYE", bye)
        self.assertIn("Call-ID: call-1", bye)

class _FrameType:
    name = "TEXT"


class _Frame:
    type = _FrameType()

    def __init__(self, data):
        self.data = data


def _response(request, status, reason, *extra):
    lines = [
        f"SIP/2.0 {status} {reason}",
        *[f"Via: {value}" for value in request.values("Via")],
        f"From: {request.value('From')}",
        f"To: {request.value('To')};tag=server",
        f"Call-ID: {request.value('Call-ID')}",
        f"CSeq: {request.value('CSeq')}",
        *extra,
        "Content-Length: 0",
        "",
        "",
    ]
    return "\r\n".join(lines)


class _FakeWebSocket:
    protocol = "sip"

    def __init__(self):
        self.closed = False
        self.frames = asyncio.Queue()
        self.sent = []
        self.invite_sent = False

    async def send_str(self, raw):
        self.sent.append(raw)
        message = parse_message(raw)
        if message.method == "REGISTER":
            expires = message.value("Expires")
            authorization = message.value("Authorization")
            if expires != "0" and authorization is None:
                await self.frames.put(_Frame(_response(
                    message, 401, "Unauthorized",
                    'WWW-Authenticate: Digest realm="door", nonce="nonce", algorithm=MD5, qop="auth"',
                )))
            else:
                await self.frames.put(_Frame(_response(message, 200, "OK")))
                if expires != "0" and not self.invite_sent:
                    self.invite_sent = True
                    await self.frames.put(_Frame(
                        (lambda body:
                        "INVITE sip:contact@invalid SIP/2.0\r\n"
                        "Via: SIP/2.0/WSS proxy;branch=z9hG4bK-call\r\n"
                        "From: <sip:panel@door>;tag=remote\r\n"
                        "To: <sip:alice@door>\r\n"
                        "Contact: <sip:panel@door;transport=ws>\r\n"
                        "Call-ID: incoming-call\r\n"
                        "CSeq: 7 INVITE\r\n"
                        "Content-Type: application/sdp\r\n"
                        f"Content-Length: {len(body.encode('utf-8'))}\r\n\r\n"
                        + body)(
                            "v=0\r\n"
                            "o=- 1 1 IN IP4 192.0.2.1\r\n"
                            "s=-\r\n"
                            "t=0 0\r\n"
                            "m=audio 49170 UDP/TLS/RTP/SAVPF 111\r\n"
                            "a=mid:0\r\n"
                        )
                    ))
        elif message.method == "BYE":
            await self.frames.put(_Frame(_response(message, 200, "OK")))
        elif message.status == 200 and message.value("CSeq", "").endswith(" INVITE"):
            await self.frames.put(_Frame(
                "ACK sip:contact@invalid SIP/2.0\r\n"
                "Via: SIP/2.0/WSS proxy;branch=z9hG4bK-call\r\n"
                "From: <sip:panel@door>;tag=remote\r\n"
                "To: <sip:alice@door>;tag=local\r\n"
                "Call-ID: incoming-call\r\n"
                "CSeq: 7 ACK\r\n"
                "Content-Length: 0\r\n\r\n"
            ))

    async def receive(self):
        return await self.frames.get()

    async def close(self, **_kwargs):
        self.closed = True


class _TestDecliner(SipDecliner):
    async def _open_websocket(self):
        self.ws = _FakeWebSocket()


class SipFlowTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(importlib.util.find_spec("aiortc"), "aiortc is not installed")
    async def test_real_webrtc_answer_smoke(self):
        from aiortc import RTCConfiguration, RTCPeerConnection

        caller = RTCPeerConnection(RTCConfiguration(iceServers=[]))
        peer = None
        try:
            caller.addTransceiver("audio", direction="sendonly")
            offer = await caller.createOffer()
            await caller.setLocalDescription(offer)
            peer, answer = await create_inactive_webrtc_answer(caller.localDescription.sdp)
            self.assertIn("a=ice-ufrag:", answer)
            self.assertIn("a=fingerprint:", answer)
            self.assertIn("a=inactive", answer)
            self.assertNotIn("m=audio 0 ", answer)
            self.assertEqual(
                ["inactive"],
                [transceiver.direction for transceiver in peer.getTransceivers()],
            )
        finally:
            if peer is not None:
                await peer.close()
            await caller.close()

    async def test_webrtc_answer_uses_transport_but_attaches_no_media(self):
        peers = []

        class FakeTransceiver:
            direction = "recvonly"

        class FakePeer:
            def __init__(self, configuration):
                self.configuration = configuration
                self.transceivers = [FakeTransceiver(), FakeTransceiver()]
                self.localDescription = None
                self.closed = False
                peers.append(self)

            async def setRemoteDescription(self, description):
                self.remote = description

            def getTransceivers(self):
                return self.transceivers

            async def createAnswer(self):
                return types.SimpleNamespace(sdp="draft", type="answer")

            async def setLocalDescription(self, _description):
                self.localDescription = types.SimpleNamespace(
                    sdp=(
                        "v=0\r\n"
                        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
                        "a=ice-ufrag:local\r\n"
                        "a=fingerprint:sha-256 00:11\r\n"
                        "a=inactive\r\n"
                    ),
                    type="answer",
                )

            async def close(self):
                self.closed = True

        fake_aiortc = types.SimpleNamespace(
            RTCConfiguration=lambda **kwargs: kwargs,
            RTCPeerConnection=FakePeer,
            RTCSessionDescription=lambda **kwargs: types.SimpleNamespace(**kwargs),
        )
        with patch.dict(sys.modules, {"aiortc": fake_aiortc}):
            peer, answer = await create_inactive_webrtc_answer("v=0\r\nm=audio 9 RTP/AVP 0\r\n")

        self.assertIn("a=ice-ufrag:local", answer)
        self.assertIn("a=fingerprint:sha-256", answer)
        self.assertEqual(["inactive", "inactive"], [item.direction for item in peer.transceivers])
        self.assertFalse(peer.closed)
        await peer.close()

    async def test_register_ring_answer_ack_bye_and_unregister(self):
        events = []
        credentials = SipCredentials(
            "alice", "secret", "door", "wss://webrtc.domofon.mts.ru/ws"
        )
        decliner = _TestDecliner(
            credentials,
            expires_at=time.time() + 10,
            event=lambda kind, **details: events.append((kind, details)),
        )
        class FlowPeer:
            closed = False

            async def close(self):
                self.closed = True

        peer = FlowPeer()
        sdp_answer = (
            "v=0\r\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
            "a=ice-ufrag:local\r\n"
            "a=fingerprint:sha-256 00:11\r\n"
            "a=inactive\r\n"
        )
        with patch(
            "vdome.vdome_sip.create_inactive_webrtc_answer",
            return_value=(peer, sdp_answer),
        ):
            task = asyncio.create_task(decliner.run())
            for _attempt in range(50):
                if any(kind == "sip_ringing_sent" for kind, _details in events):
                    break
                await asyncio.sleep(0)
            decliner.request_decline()
            outcome = await asyncio.wait_for(task, 2)
        self.assertTrue(outcome.confirmed)
        self.assertTrue(peer.closed)
        self.assertEqual("answered_and_ended", outcome.result)
        starts = [message.split("\r\n", 1)[0] for message in decliner.ws.sent]
        self.assertIn("SIP/2.0 180 Ringing", starts)
        self.assertIn("SIP/2.0 200 OK", starts)
        self.assertIn("BYE sip:panel@door;transport=ws SIP/2.0", starts)
        self.assertNotIn("SIP/2.0 600 Busy Everywhere", starts)
        self.assertLess(
            starts.index("SIP/2.0 200 OK"),
            starts.index("BYE sip:panel@door;transport=ws SIP/2.0"),
        )
        self.assertGreaterEqual(starts.count("REGISTER sip:door SIP/2.0"), 3)
        self.assertIn("sip_bye_sent", [kind for kind, _details in events])
        self.assertIn("sip_answer_acknowledged", [kind for kind, _details in events])
        self.assertIn("sip_bye_result", [kind for kind, _details in events])


if __name__ == "__main__":
    unittest.main()

import unittest
from unittest.mock import patch

from vdome.vdome_client import DEVICES, VdomeError, VdomeSession, request


class CallAwareOpenTests(unittest.TestCase):
    def test_open_for_call_uses_session_header_and_no_lock_number(self):
        session = VdomeSession(
            {"accessToken": "access", "refreshToken": "refresh"},
            persist=lambda _tokens: None,
        )
        with patch("vdome.vdome_client.request") as call:
            session.open_door_for_call("panel/one", "call-session", deadline=None)

        _method, path = call.call_args.args
        self.assertEqual("POST", _method)
        self.assertEqual(f"{DEVICES}/intercoms/panel%2Fone/lock", path)
        self.assertEqual({"X-Call-Session-ID": "call-session"},
                         call.call_args.kwargs["extra_headers"])
        self.assertEqual({"action": "open"}, call.call_args.kwargs["payload"])

    def test_extra_headers_are_strictly_limited(self):
        with self.assertRaises(VdomeError):
            request("GET", "/test", extra_headers={"Authorization": "secret"})
        with self.assertRaises(VdomeError):
            request("GET", "/test", extra_headers={"X-Call-Session-ID": "bad\nvalue"})


if __name__ == "__main__":
    unittest.main()

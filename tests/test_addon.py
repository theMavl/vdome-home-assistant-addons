import json
import tempfile
import unittest
from pathlib import Path

from vdome.vdome_addon import API_TOKEN_ENV, AddonSettings, load_addon_settings, request_access
from vdome.vdome_client import VdomeError
from vdome.vdome_env import EnvFile


class AddonSettingsTests(unittest.TestCase):
    def test_standalone_mode_does_not_create_token(self):
        with tempfile.TemporaryDirectory() as directory:
            env = EnvFile(Path(directory) / ".env")
            settings = load_addon_settings(Path(directory), env, {})
            self.assertFalse(settings.enabled)
            self.assertFalse(env.path.exists())

    def test_addon_generates_and_reuses_api_token(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "options.json").write_text(json.dumps({"log_level": "warning"}), encoding="utf-8")
            env = EnvFile(root / ".env")
            first = load_addon_settings(root, env, {"VDOME_HA_ADDON": "1"})
            second = load_addon_settings(root, env, {"VDOME_HA_ADDON": "1"})
            self.assertTrue(first.enabled)
            self.assertEqual("WARNING", first.log_level)
            self.assertEqual(first.api_token, second.api_token)
            self.assertEqual(first.api_token, env.values()[API_TOKEN_ENV])

    def test_complete_firebase_options_are_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            options = {
                "firebase_project_id": "project",
                "firebase_app_id": "app",
                "firebase_api_key": "key",
                "firebase_sender_id": "sender",
                "vdome_app_version": "3.0.4",
            }
            (root / "options.json").write_text(json.dumps(options), encoding="utf-8")
            env = EnvFile(root / ".env")
            load_addon_settings(root, env, {"VDOME_HA_ADDON": "true"})
            self.assertEqual("project", env.values()["VDOME_FIREBASE_PROJECT_ID"])
            self.assertEqual("3.0.4", env.values()["VDOME_APP_VERSION"])

    def test_import_file_is_applied_and_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            imported = root / "import.env"
            imported.write_text("VDOME_ACCESS_TOKEN=access\nVDOME_REFRESH_TOKEN=refresh\n", encoding="utf-8")
            env = EnvFile(root / ".env")
            settings = load_addon_settings(
                root,
                env,
                {"VDOME_HA_ADDON": "1", "VDOME_IMPORT_ENV": str(imported)},
            )
            self.assertTrue(settings.enabled)
            self.assertEqual("access", env.values()["VDOME_ACCESS_TOKEN"])
            self.assertFalse(imported.exists())

    def test_partial_firebase_options_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "options.json").write_text(
                json.dumps({"firebase_project_id": "project"}), encoding="utf-8"
            )
            with self.assertRaises(VdomeError):
                load_addon_settings(root, EnvFile(root / ".env"), {"VDOME_HA_ADDON": "1"})


class RequestAccessTests(unittest.TestCase):
    def setUp(self):
        self.settings = AddonSettings(
            enabled=True,
            api_token="x" * 32,
            api_base_url="http://app:8080",
            trusted_proxies=frozenset({"172.30.32.2"}),
        )

    def test_ingress_proxy_can_use_ui(self):
        self.assertEqual("ingress", request_access(self.settings, "172.30.32.2", "/ui/status"))

    def test_health_check_is_limited_to_loopback(self):
        self.assertEqual("health", request_access(self.settings, "127.0.0.1", "/healthz"))
        self.assertEqual("health", request_access(self.settings, "::1", "/healthz"))
        self.assertIsNone(request_access(self.settings, "172.30.0.10", "/healthz"))

    def test_api_requires_bearer_token(self):
        self.assertIsNone(request_access(self.settings, "172.30.0.10", "/api/v1/status"))
        self.assertEqual(
            "api",
            request_access(self.settings, "172.30.0.10", "/api/v1/status", f"Bearer {'x' * 32}"),
        )

    def test_non_ingress_client_cannot_use_ui(self):
        self.assertIsNone(request_access(self.settings, "172.30.0.10", "/ui/status", f"Bearer {'x' * 32}"))


if __name__ == "__main__":
    unittest.main()

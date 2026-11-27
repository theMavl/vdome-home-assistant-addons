import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "vdome"


class IngressStaticTests(unittest.TestCase):
    def test_ui_does_not_use_root_relative_urls(self):
        html = (ROOT / "static" / "vdome_ui.html").read_text(encoding="utf-8")
        javascript = (ROOT / "static" / "vdome_ui.js").read_text(encoding="utf-8")
        self.assertNotIn('src="/', html)
        self.assertNotIn('href="/', html)
        self.assertNotIn("request('/", javascript)

    def test_ui_can_be_embedded_by_home_assistant(self):
        service = (ROOT / "vdome" / "vdome_service.py").read_text(encoding="utf-8")
        self.assertIn("frame-ancestors 'self'", service)
        self.assertNotIn("frame-ancestors 'none'", service)


if __name__ == "__main__":
    unittest.main()

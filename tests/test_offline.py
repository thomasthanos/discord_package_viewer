"""The viewer must not depend on a CDN for its charts."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import generate_discord_viewer as g
from tests.helpers import generated_html


class OfflineTest(unittest.TestCase):
    def test_chart_js_is_inlined(self):
        html = generated_html()[0]
        self.assertNotIn("cdn.jsdelivr.net", html)
        self.assertIn("Chart.js v4", html)

    def test_resource_path_uses_meipass_when_frozen(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(sys, "_MEIPASS", tmp, create=True):
                self.assertEqual(g._resource_path("vendor", "x.js"), Path(tmp) / "vendor" / "x.js")

    def test_missing_vendor_falls_back_to_cdn(self):
        with mock.patch.object(g, "_resource_path", lambda *p: Path("Z:/nope/missing.js")):
            with self.assertLogs("discord_viewer", level="WARNING"):
                tag = g._vendor_script_tag("missing.js", "https://example.invalid/x.js")
        self.assertEqual(tag, '<script src="https://example.invalid/x.js"></script>')


if __name__ == "__main__":
    unittest.main()

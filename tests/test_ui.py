"""Checks on the Checkpoint front-end files (ui/checkpoint.js, .css, HTML skeletons)."""
import re
import unittest
from pathlib import Path

import checkpoint_ui
from tests.helpers import generated_html, node_check

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "ui" / "checkpoint.js").read_text(encoding="utf-8")


def _block(lang):
    m = re.search(r"\n    %s: \{(.*?)\n    \},\n" % lang, JS, re.S)
    assert m, lang
    return set(re.findall(r"(\w+):\s*'", m.group(1)))


class StringsTest(unittest.TestCase):
    def test_greek_and_english_have_the_same_keys(self):
        el, en = _block("el"), _block("en")
        self.assertEqual(sorted(el - en), [])
        self.assertEqual(sorted(en - el), [])

    def test_every_used_key_exists(self):
        keys = _block("en")
        used = set(re.findall(r"\bt[x]?\('(\w+)'", JS))
        used |= set(re.findall(r"data-cp-t=\"(\w+)\"", checkpoint_ui.HOME_HTML))
        # keys built dynamically: persona titles/descriptions
        used = {k for k in used if not k.endswith("_")}
        self.assertEqual(sorted(used - keys), [])
        for k in ("owl", "bird", "weekend", "rapid", "novel", "voice", "comic", "steady"):
            self.assertIn("p_" + k, keys)
            self.assertIn("pd_" + k, keys)


class UiFilesTest(unittest.TestCase):
    def test_js_compiles(self):
        res = node_check(JS)
        if res == "skip":
            self.skipTest("node not installed")
        self.assertIsNone(res, res)

    def test_ui_injected_into_viewer(self):
        html = generated_html()[0]
        self.assertIn('id="cp"', html)
        self.assertIn('id="cp-sec-heatmap"', html)
        self.assertIn("window.CP", html)
        self.assertIn(".cp-slide", html)

    def test_overlay_lives_outside_app(self):
        html = generated_html()[0]
        app_end = html.index('<!-- SETTINGS MODAL -->')
        self.assertLess(html.index('id="cp" class="cp"'), app_end)
        self.assertGreater(html.index('id="cp" class="cp"'), html.index("init();"))

    def test_share_controls_in_overlay(self):
        # top-bar share button, the sheet it opens, and the custom year picker
        for el in ('id="cp-share"', 'id="cp-sheet"', 'id="cp-year-menu"'):
            self.assertIn(el, checkpoint_ui.OVERLAY_HTML)
        self.assertNotIn("<select", checkpoint_ui.OVERLAY_HTML)
        for hook in ("CP.share = openSheet", "function zipFiles", "function shareText"):
            self.assertIn(hook, JS)

    def test_missing_ui_disables_cleanly(self):
        from unittest import mock
        with mock.patch.object(checkpoint_ui, "_read", lambda name: ""):
            ui = checkpoint_ui.load_ui()
        self.assertEqual(ui, {"css": "", "js": "", "enhance_js": "", "home_html": "", "overlay_html": ""})

    def test_enhance_js_compiles_and_is_injected(self):
        src = (ROOT / "ui" / "enhance.js").read_text(encoding="utf-8")
        res = node_check(src)
        if res != "skip":
            self.assertIsNone(res, res)
        html = generated_html()[0]
        self.assertIn("window.UIX", html)
        self.assertIn(".uix-tip", html)
        self.assertIn("UIX.onContextMenu", html)

    def test_fonts_are_inlined(self):
        html = generated_html()[0]
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertIn("url(data:font/woff2;base64,", html)
        for fam in ("Sofia Sans Extra Condensed", "Noto Serif Display", "JetBrains Mono"):
            self.assertIn("font-family: '%s'" % fam, html)

    def test_version_in_output(self):
        import generate_discord_viewer as g
        html = generated_html()[0]
        self.assertIn('content="Discord Archive Viewer %s"' % g.__version__, html)


class TenorGoneTest(unittest.TestCase):
    def test_404_marks_gif_as_deleted(self):
        import io
        import urllib.error
        from unittest import mock
        import generate_discord_viewer as g
        err = urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO(b""))
        with mock.patch("urllib.request.urlopen", side_effect=err):
            self.assertIsNone(g.fetch_tenor_thumb("123"))
        err500 = urllib.error.HTTPError("u", 500, "err", {}, io.BytesIO(b""))
        with mock.patch("urllib.request.urlopen", side_effect=err500):
            self.assertEqual(g.fetch_tenor_thumb("123"), "")


if __name__ == "__main__":
    unittest.main()

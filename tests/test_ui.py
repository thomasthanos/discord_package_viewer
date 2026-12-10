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

    def test_missing_ui_disables_cleanly(self):
        from unittest import mock
        with mock.patch.object(checkpoint_ui, "_read", lambda name: ""):
            ui = checkpoint_ui.load_ui()
        self.assertEqual(ui, {"css": "", "js": "", "home_html": "", "overlay_html": ""})


if __name__ == "__main__":
    unittest.main()

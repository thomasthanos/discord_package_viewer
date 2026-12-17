"""Games (name lookup), sessions (masked IPs) and poker."""
import json
import re
import unittest

import checkpoint_data as cd
import generate_discord_viewer as g
from tests.helpers import generated_html


class WindowedLoggingTest(unittest.TestCase):
    def test_no_stderr_means_no_logging_error(self):
        import io
        import logging
        import sys
        from unittest import mock
        root = logging.getLogger()
        saved = root.handlers[:]
        root.handlers[:] = []
        try:
            with mock.patch.object(sys, "stderr", None):
                g.configure_logging()
                self.assertTrue(all(isinstance(h, logging.NullHandler) for h in root.handlers))
                with mock.patch.object(logging.Handler, "handleError") as failed:
                    g.log.warning("%d/%d Tenor thumbs missing", 82, 1417)
                failed.assert_not_called()
            # a console run still prints warnings
            root.handlers[:] = []
            buf = io.StringIO()
            with mock.patch.object(sys, "stderr", buf):
                g.configure_logging()
                g.log.warning("visible")
            self.assertIn("[WARNING] visible", buf.getvalue())
        finally:
            root.handlers[:] = saved


class ResolveGamesTest(unittest.TestCase):
    def test_names_and_icons(self):
        calls = []

        def fetch(url):
            calls.append(url)
            if url.endswith("/rpc"):
                app = url.split("/")[-2]
                if app == "2":
                    raise OSError("blocked")
                return json.dumps({"id": app, "name": f"Game {app}", "icon": "abc"}).encode()
            return b"\x89PNG fake"

        out = cd.resolve_games(["1", "2"], fetch=fetch)
        self.assertEqual(out["1"]["name"], "Game 1")
        self.assertTrue(out["1"]["icon"].startswith("data:image/png;base64,"))
        self.assertNotIn("2", out)
        self.assertTrue(any("app-icons/1/abc.png" in u for u in calls))

    def test_empty(self):
        self.assertEqual(cd.resolve_games([]), {})


class RecapImagesTest(unittest.TestCase):
    PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 20

    def test_urls_cover_people_servers_and_custom_emoji(self):
        cp = {"data": {"2026": {
            "people": [{"id": "u1"}, {"id": "u2"}],
            "top_servers": [{"gid": "g1"}, {"gid": "g2"}],
            "emoji": [["😂", 9], ["<:pepe:11>", 5], ["<a:dance:12>", 2]]}}}
        people = {"u1": {"avatar": "https://cdn.discordapp.com/avatars/u1/x.png"}, "u2": {"avatar": ""}}
        icons = {"g1": "https://cdn.discordapp.com/icons/g1/y.png", "g2": "data:image/png;base64,AA"}
        want = cd.recap_image_urls(cp, people, icons, home_emoji=[["<:pepe:11>", 3], ["<:cat:13>", 1]])
        self.assertEqual(list(want["avatar"]), ["u1"])
        self.assertEqual(list(want["server"]), ["g1"])           # data URIs are already inline
        self.assertEqual(want["emoji"]["11"], "https://cdn.discordapp.com/emojis/11.png?size=96")
        self.assertTrue(want["emoji"]["12"].startswith("https://cdn.discordapp.com/emojis/12.gif"))
        self.assertIn("13", want["emoji"])

    def test_inline_keeps_images_only(self):
        def fetch(url):
            if "bad" in url:
                raise OSError("404")
            if "html" in url:
                return b"<html>nope</html>"
            if "big" in url:
                return self.PNG + b"0" * 400_000
            return self.PNG
        got = cd.inline_images(["https://a/ok.png", "https://a/bad.png", "https://a/html",
                                "https://a/big.png", "http://insecure/x.png"], fetch=fetch)
        self.assertEqual(list(got), ["https://a/ok.png"])
        self.assertTrue(got["https://a/ok.png"].startswith("data:image/png;base64,"))


class MaskIpTest(unittest.TestCase):
    def test_ipv4_and_ipv6(self):
        self.assertEqual(g.mask_ip("85.73.12.34"), "85.73.x.x")
        self.assertEqual(g.mask_ip("2a02:587:1234:5678::1"), "2a02:587::…")
        self.assertEqual(g.mask_ip(""), "")

    def test_ipv4_mapped_and_garbage(self):
        self.assertEqual(g.mask_ip("::ffff:85.73.12.34"), "85.73.x.x")
        self.assertEqual(g.mask_ip("not-an-ip 85.73.12.34"), "…")
        self.assertEqual(g.mask_ip("fe80::1%eth0"), "fe80::…")


class GeneratedExtrasTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = generated_html()[0]

    def const(self, name):
        return json.loads(re.search(r"const %s\s*=\s*(.*?);\n" % name, self.html).group(1))

    def test_games(self):
        games = self.const("GAMES")
        self.assertEqual([x["app_id"] for x in games], ["356875570916753438", "432980957394370572"])
        self.assertEqual(games[0]["hours"], 200.0)

    def test_sessions_are_masked(self):
        sessions = self.const("SESSIONS")
        self.assertEqual(sessions[0]["ip"], "85.73.x.x")
        self.assertNotIn("85.73.12.34", self.html)

    def test_poker(self):
        self.assertEqual(self.const("POKER")["games_won"], 3)

    def test_games_in_checkpoint(self):
        cp = self.const("CHECKPOINT")
        self.assertEqual([x["app_id"] for x in cp["data"]["2026"]["games"]], ["356875570916753438"])


if __name__ == "__main__":
    unittest.main()

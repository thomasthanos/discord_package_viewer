"""Games (name lookup), sessions (masked IPs) and poker."""
import json
import re
import unittest

import checkpoint_data as cd
import generate_discord_viewer as g
from tests.helpers import generated_html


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

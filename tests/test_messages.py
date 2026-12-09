"""Channel metadata, local timestamps and message order in the generated viewer."""
import json
import re
import unittest

import generate_discord_viewer as g
from tests.helpers import JSON_BLOCK_RE, generated_html

TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")


def js_const(html, name):
    m = re.search(r"const %s\s*=\s*(.*?);\n" % re.escape(name), html)
    return json.loads(m.group(1))


class DescribeChannelTest(unittest.TestCase):
    def test_dm_from_label(self):
        d = g.describe_channel("Direct Message with alice#0", {}, {}, "1")
        self.assertEqual((d["type"], d["server"], d["name"]), ("DM", "DM", "alice#0"))

    def test_dm_peer_from_recipients(self):
        d = g.describe_channel("", {"kind": "dm", "recipients": ["1", "2"]}, {"2": "Alice"}, "1")
        self.assertEqual((d["peer"], d["name"]), ("2", "Alice"))

    def test_group_dm(self):
        d = g.describe_channel(None, {"kind": "group", "name": "", "recipients": ["1", "2", "3"]},
                               {"2": "Alice", "3": "Bob"}, "1")
        self.assertEqual((d["type"], d["group"], d["name"]), ("DM", True, "Alice, Bob"))
        self.assertEqual(d["members"], ["2", "3"])

    def test_guild_name_with_in(self):
        meta = {"kind": "guild", "name": "hang in there", "gid": "9", "gname": "Voice Hangout"}
        d = g.describe_channel("hang in there in Voice Hangout", meta)
        self.assertEqual((d["name"], d["server"], d["gid"]), ("hang in there", "Voice Hangout", "9"))

    def test_label_fallback(self):
        d = g.describe_channel("general in Cool Server", {})
        self.assertEqual((d["name"], d["server"], d["type"]), ("general", "Cool Server", "SERVER"))

    def test_channel_kind(self):
        self.assertEqual(g._channel_kind(1), "dm")
        self.assertEqual(g._channel_kind("GROUP_DM"), "group")
        self.assertEqual(g._channel_kind("GUILD_TEXT"), "guild")
        self.assertEqual(g._channel_kind("11"), "guild")


class GeneratedMessagesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html, _, cls.info, _ = generated_html()
        cls.channels = js_const(cls.html, "CHANNELS")
        cls.msgs = {bid[len("ch-msgs-"):]: json.loads(body)
                    for bid, body in JSON_BLOCK_RE.findall(cls.html) if bid.startswith("ch-msgs-")}

    def test_group_dm_is_listed_with_dms(self):
        grp = [c for c in self.channels if c.get("group")]
        self.assertEqual(len(grp), 1)
        self.assertEqual((grp[0]["type"], grp[0]["name"]), ("DM", "the squad"))

    def test_server_ids_and_names(self):
        hang = next(c for c in self.channels if c["name"] == "hang in there")
        self.assertEqual(hang["server"], "Voice Hangout")
        self.assertEqual(hang["gid"], self.info["guild_voice"])

    def test_timestamps_local_and_sorted(self):
        for cid, msgs in self.msgs.items():
            with self.subTest(channel=cid):
                ts = [m["ts"] for m in msgs]
                self.assertTrue(all(TS_RE.match(t) for t in ts), ts[:3])
                self.assertEqual(ts, sorted(ts))
                ch = next(c for c in self.channels if c["id"] == cid)
                self.assertEqual((ch["first_ts"], ch["last_ts"]), (ts[0], ts[-1]))

    def test_stats(self):
        stats = js_const(self.html, "STATS")
        self.assertEqual(stats["servers"], 2)
        self.assertGreater(stats["total_words"], stats["total"])
        self.assertNotIn("https", dict(stats["words"]))
        emoji = dict(stats["emoji"])
        self.assertIn("😂", emoji)
        self.assertNotIn("😂😂😂", emoji)
        top_dm_ids = [row[2] for row in stats["top_dms"]]
        grp = next(c for c in self.channels if c.get("group"))
        self.assertNotIn(grp["id"], top_dm_ids)


if __name__ == "__main__":
    unittest.main()

"""Per-year recap accumulation, streaks, milestones and people ranking."""
import re
import json
import unittest

import checkpoint_data as cd
from tests.helpers import generated_html


def add(acc, ts, c="hello world", ch="A", mid="1", a=""):
    acc.add(ts, c, a, ch, mid)


class AccumulatorTest(unittest.TestCase):
    def setUp(self):
        self.acc = cd.RecapAccumulator()
        add(self.acc, "2026-03-02T23:30:00", "χαχαχα πάμε για καφέ;", "A", "10")
        add(self.acc, "2026-03-02T08:00:00", "ΤΙ ΛΕΣ ΤΩΡΑ", "B", "5")
        add(self.acc, "2026-07-04T12:00:00", "δες https://youtu.be/x 😂😂 <@42>", "A", "20")
        add(self.acc, "2025-03-02T10:00:00", "πέρσι " + "λόγια " * 40, "A", "1")

    def test_year_totals(self):
        y = self.acc.years["2026"]
        self.assertEqual(y["msgs"], 3)
        self.assertEqual(y["hours"][23], 1)
        self.assertEqual(y["weekdays"][0], 2)          # 2026-03-02 is a Monday
        self.assertEqual(y["monthly"][2], 2)
        self.assertEqual((y["laughs"], y["questions"], y["caps"], y["links"]), (2, 1, 1, 1))
        self.assertEqual(y["domains"]["youtube.com"], 1)
        self.assertEqual(y["emoji"]["😂"], 2)
        self.assertEqual(y["mentions"]["42"], 1)

    def test_first_and_longest(self):
        y = self.acc.years["2026"]
        self.assertEqual(y["first"]["ts"], "2026-03-02T08:00:00")
        self.assertEqual(y["longest"]["ch"], "A")
        self.assertTrue(self.acc.years["2025"]["longest"]["preview"].startswith("πέρσι"))

    def test_channel_months_days_and_on_this_day(self):
        self.assertEqual(self.acc.ch_month[("A", "2026-03")], 1)
        self.assertEqual(self.acc.day_counts()["2026-03-02"], 2)
        otd = self.acc.on_this_day()
        self.assertEqual(sorted(r[0] for r in otd["03-02"]), [2025, 2026])
        hm = self.acc.heatmap()
        self.assertEqual(hm["2026-03-02"][0], 2)


class StreakTest(unittest.TestCase):
    def test_streak_is_clipped_to_the_year(self):
        days = {"2025-12-30": 1, "2025-12-31": 4, "2026-01-01": 2, "2026-01-02": 1,
                "2026-01-05": 9}
        r25 = cd.streaks_and_peaks(days, "2025")
        r26 = cd.streaks_and_peaks(days, "2026")
        self.assertEqual(r25["streak"], {"len": 2, "start": "2025-12-30", "end": "2025-12-31"})
        self.assertEqual(r26["streak"]["len"], 2)
        self.assertEqual(r26["busiest"], ["2026-01-05", 9])
        self.assertEqual(r26["active_days"], 3)


class MilestoneTest(unittest.TestCase):
    def test_nth_message_across_channels(self):
        all_msgs = {
            "A": [{"id": "1", "ts": "2026-01-01T10:00:00", "c": "a1", "a": ""},
                  {"id": "4", "ts": "2026-01-02T10:00:00", "c": "a2", "a": ""}],
            "B": [{"id": "2", "ts": "2026-01-01T11:00:00", "c": "b1", "a": ""},
                  {"id": "3", "ts": "2026-01-01T11:00:00", "c": "b2", "a": ""}],
        }
        days = {"2026-01-01": 3, "2026-01-02": 1}
        ms = cd.find_milestones(days, all_msgs, thresholds=(1, 3, 4, 10))
        self.assertEqual([(m["n"], m["preview"]) for m in ms], [(1, "a1"), (3, "b2"), (4, "a2")])


class RankPeopleTest(unittest.TestCase):
    def test_blocked_self_and_groups(self):
        acc = cd.RecapAccumulator()
        for i in range(30):
            add(acc, f"2026-01-{1 + i % 28:02d}T10:00:00", ch="EVE", mid=str(i))
        for i in range(10):
            add(acc, f"2026-02-{1 + i:02d}T10:00:00", ch="ALI", mid=str(100 + i))
        for i in range(12):
            add(acc, f"2026-02-{1 + i:02d}T10:00:00", ch="BOB", mid=str(200 + i))
        for i in range(50):
            add(acc, f"2026-03-{1 + i % 28:02d}T10:00:00", ch="GRP", mid=str(300 + i))
        channels = [
            {"id": "EVE", "type": "DM", "name": "eve#0", "peer": "e", "group": False},
            {"id": "ALI", "type": "DM", "name": "alice", "peer": "a", "group": False},
            {"id": "BOB", "type": "DM", "name": "bob", "peer": "b", "group": False},
            {"id": "GRP", "type": "DM", "name": "squad", "peer": "", "group": True,
             "members": ["a", "b"]},
        ]
        act_year = {"dm_calls": {"ALI": {"ms": 30 * 60000, "n": 2, "group": False},
                                 "EVE": {"ms": 999 * 60000, "n": 9, "group": False}}}
        people, groups = cd.rank_people("2026", acc, act_year, channels,
                                        blocked={"e"}, self_id="me", user_map={"a": "Alice"})
        self.assertEqual([p["id"] for p in people], ["a", "b"])   # 10 msgs + 30 min beats 12
        self.assertEqual(people[0]["name"], "Alice")
        self.assertEqual(people[0]["call_ms"], 30 * 60000)
        self.assertEqual(groups[0]["ch"], "GRP")

    def test_blocked_by_username_when_no_peer(self):
        acc = cd.RecapAccumulator()
        add(acc, "2026-01-01T10:00:00", ch="EVE")
        channels = [{"id": "EVE", "type": "DM", "name": "eve#0", "peer": "", "group": False}]
        people, _ = cd.rank_people("2026", acc, {}, channels, blocked={"eve"}, self_id="me")
        self.assertEqual(people, [])


class GeneratedCheckpointTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html, _, cls.info, _ = generated_html()
        m = re.search(r"const CHECKPOINT\s*=\s*(.*?);\n", cls.html)
        cls.cp = json.loads(m.group(1))

    def test_years_and_partial(self):
        self.assertEqual(self.cp["years"], ["2024", "2025", "2026"])
        y26 = self.cp["data"]["2026"]
        self.assertTrue(y26["partial"])
        stats = json.loads(re.search(r"const STATS\s*=\s*(.*?);\n", self.html).group(1))
        self.assertEqual(y26["range"][1], stats["last_ts"][:10])
        self.assertEqual(self.cp["data"]["2024"]["range"][0], stats["first_ts"][:10])

    def test_sidekick_excludes_blocked_user(self):
        people = self.cp["data"]["2026"]["people"]
        alice = self.info["people"]["alice"]["id"]
        eve = self.info["people"]["eve"]["id"]
        self.assertEqual(people[0]["id"], alice)
        self.assertNotIn(eve, [p["id"] for p in people])
        self.assertEqual(people[0]["call_ms"], 10 * 3600 * 1000)

    def test_voice_servers_and_hangout(self):
        y26 = self.cp["data"]["2026"]
        self.assertAlmostEqual(y26["voice"]["ms"] / 3600000, 81.5)
        self.assertEqual(y26["hangout"]["gid"], self.info["guild_voice"])
        names = [s["name"] for s in y26["top_servers"]]
        self.assertIn("Voice Hangout", names)
        self.assertEqual(y26["groups"][0]["name"], "the squad")

    def test_home_counts_recorded_sessions(self):
        stats = json.loads(re.search(r"const STATS\s*=\s*(.*?);\n", self.html).group(1))
        sessions = sum(year["voice"]["sessions"] for year in self.cp["data"].values() if year["voice"])
        self.assertEqual(stats["voice"], sessions)

    def test_previous_year_comparison(self):
        prev = self.cp["data"]["2026"]["prev"]
        self.assertIsNotNone(prev)
        self.assertEqual(prev["year"], "2025")
        # All of the fixture's 2025 voice time falls within the comparison.
        self.assertGreaterEqual(prev["msgs"], 30)
        self.assertTrue(0 < prev["active_days"] <= prev["msgs"])
        self.assertAlmostEqual(prev["voice_ms"] / 3600000, self.cp["data"]["2025"]["voice"]["ms"] / 3600000)

    def test_payload_size(self):
        size = sum(len(m.group(1)) for m in re.finditer(
            r"const (?:CHECKPOINT|HEATMAP|ON_THIS_DAY|MILESTONES|PEOPLE)\s*=\s*(.*?);\n", self.html))
        self.assertLess(size, 2_000_000)

    def test_milestones_present(self):
        m = re.search(r"const MILESTONES\s*=\s*(.*?);\n", self.html)
        ms = json.loads(m.group(1))
        self.assertEqual([x["n"] for x in ms], [1, 1000])


class ComparisonCutoffTest(unittest.TestCase):
    def test_voice_uses_matching_days_and_omits_missing_data(self):
        recap = cd.RecapAccumulator()
        for i in range(35):
            add(recap, "2025-06-05T10:00:00", mid=str(i))
        add(recap, "2026-06-05T10:00:00")
        daily = {"2025-06-04": 3600000, "2025-06-20": 7200000}
        activity = {"years": {"2025": {"daily_voice_ms": daily}}}
        def compared():
            return cd.build_checkpoint(recap, activity, [], data_end="2026-06-05")["data"]["2026"]["prev"]
        self.assertEqual(compared()["voice_ms"], 3600000)
        del daily["2025-06-04"]
        self.assertIsNone(compared()["voice_ms"])


if __name__ == "__main__":
    unittest.main()


class BlockedNeverShownTest(unittest.TestCase):
    def test_blocked_name_absent_from_checkpoint(self):
        html = generated_html()[0]
        cp = re.search(r"const CHECKPOINT\s*=\s*(.*?);\n", html).group(1)
        eve_id = generated_html()[2]["people"]["eve"]["id"]
        self.assertNotIn(eve_id, cp)
        self.assertIsNone(re.search(r'"eve(#0)?"', cp, re.I))
        self.assertIsNone(re.search(r'_?ms": \d+\.', cp))   # whole milliseconds

"""Activity event parsing: voice hours, calls, dedupe across folders."""
import json
import tempfile
import unittest
from pathlib import Path

import checkpoint_data as cd
from tests.helpers import fake_package

H = 3600 * 1000


def utc_loc():
    return cd.Localizer(offset_fn=lambda dt: 0)


class FakePackageActivityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pkg, cls.info, _ = fake_package()
        cls.act = cd.parse_activity(pkg, utc_loc())
        cls.y26 = cls.act["years"]["2026"]

    def test_folders_and_duplicates(self):
        self.assertEqual(sorted(self.act["folders"]), ["reporting", "tns"])
        self.assertGreater(self.act["duplicates"], 0)

    def test_voice_total_2026_excludes_stream_and_bogus(self):
        # Alice 10 h + Bob 1.5 h + Eve 40 h + server 30 h = 81.5 h
        self.assertAlmostEqual(self.y26["voice_ms"] / H, 81.5)
        self.assertEqual(self.y26["sessions"], 10 + 3 + 20 + 15)

    def test_leave_voice_channel_fallback_month(self):
        self.assertAlmostEqual(self.act["years"]["2024"]["voice_ms"] / H, 4.0)

    def test_dm_calls_by_channel(self):
        alice_dm, bob_dm = self.info["channels"][0], self.info["channels"][1]
        self.assertAlmostEqual(self.y26["dm_calls"][alice_dm]["ms"] / H, 10)
        self.assertEqual(self.y26["dm_calls"][alice_dm]["n"], 10)
        self.assertAlmostEqual(self.y26["dm_calls"][bob_dm]["ms"] / H, 1.5)

    def test_by_guild_and_channel(self):
        gv = self.info["guild_voice"]
        self.assertAlmostEqual(self.y26["by_guild"][gv] / H, 30)
        self.assertAlmostEqual(self.y26["by_channel"][self.info["voice_ch"]]["ms"] / H, 30)

    def test_longest_and_speaking(self):
        self.assertEqual(self.y26["longest"]["ms"], 2 * H)
        self.assertAlmostEqual(self.y26["speaking_ms"] / H, 10 * 1200000 / H)
        self.assertAlmostEqual(self.y26["listening_ms"] / H, 10 * 2400000 / H)

    def test_go_live(self):
        self.assertAlmostEqual(self.y26["stream_ms"] / H, 1.5)

    def test_event_counts_deduped(self):
        self.assertEqual(self.y26["events"]["app_opened"], 300)
        self.assertEqual(self.act["years"]["2025"]["events"]["app_opened"], 200)
        self.assertEqual(self.y26["events"]["add_reaction"], 50)

    def test_legacy_totals(self):
        self.assertEqual(self.act["totals"]["voice_connection_success"], 30)


class EdgeCasesTest(unittest.TestCase):
    def _write(self, folder, lines):
        d = Path(self.tmp.name) / "Activity" / folder
        d.mkdir(parents=True, exist_ok=True)
        (d / "events-2026-00000-of-00001.json").write_text("\n".join(lines), encoding="utf-8")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_activity_folder(self):
        act = cd.parse_activity(Path(self.tmp.name), utc_loc())
        self.assertEqual(act["years"], {})
        self.assertEqual(act["folders"], [])

    def test_ms_suffixed_fields_and_seconds_fallback(self):
        self._write("analytics", [
            json.dumps({"event_type": "voice_disconnect", "event_id": "a",
                        "timestamp": "2026-01-05T10:00:00Z", "duration_connected_ms": 600000,
                        "channel_id": "1", "guild_id": "9", "channel_type": 2}),
            json.dumps({"event_type": "voice_disconnect", "event_id": "b",
                        "client_track_timestamp": "2026-01-06T10:00:00Z",
                        "duration_connected": 120, "channel_id": "1", "guild_id": "9"}),
            "garbage line",
        ])
        act = cd.parse_activity(Path(self.tmp.name), utc_loc())
        self.assertEqual(act["years"]["2026"]["voice_ms"], 600000 + 120000)

    def test_device_clock_years_off_uses_server_time(self):
        # A phone whose clock said 2075: the server "timestamp" is right, and an
        # event that only has a client time in the future is dropped.
        self._write("analytics", [
            json.dumps({"event_type": "app_opened", "event_id": "a",
                        "client_track_timestamp": "2075-06-01T10:00:00Z",
                        "timestamp": "2026-06-01T10:00:00Z"}),
            json.dumps({"event_type": "app_opened", "event_id": "b",
                        "client_track_timestamp": "2075-06-02T10:00:00Z"}),
            json.dumps({"event_type": "voice_disconnect", "event_id": "c",
                        "client_track_timestamp": "2076-01-02T10:00:00Z", "duration": 60000}),
            json.dumps({"event_type": "app_opened", "event_id": "d",
                        "timestamp": "2009-01-01T10:00:00Z"}),
        ])
        from datetime import datetime
        act = cd.parse_activity(Path(self.tmp.name), utc_loc(), now=datetime(2026, 12, 17))
        self.assertEqual(sorted(act["years"]), ["2026"])
        self.assertEqual(act["years"]["2026"]["events"]["app_opened"], 1)
        self.assertEqual(act["range"][1][:4], "2026")

    def test_monthly_max_of_sources(self):
        self._write("reporting", [
            json.dumps({"event_type": "voice_disconnect", "event_id": "a",
                        "timestamp": "2026-02-05T10:00:00Z", "duration": 60000}),
            json.dumps({"event_type": "leave_voice_channel", "event_id": "b",
                        "timestamp": "2026-02-06T10:00:00Z", "duration": 600000}),
        ])
        act = cd.parse_activity(Path(self.tmp.name), utc_loc())
        # leave_voice_channel has more for February → it wins for that month
        self.assertEqual(act["years"]["2026"]["voice_ms"], 600000)

    def test_uses_disjoint_sessions_from_both_sources(self):
        events = [
            ("voice_disconnect", "2026-02-05T10:00:00Z", 600000),
            ("leave_voice_channel", "2026-02-05T10:00:01Z", 600000),
            ("leave_voice_channel", "2026-02-06T10:00:00Z", 300000),
        ]
        self._write("reporting", [
            json.dumps({"event_type": kind, "timestamp": ts, "duration_ms": ms, "channel_id": "1"})
            for kind, ts, ms in events
        ])
        year = cd.parse_activity(Path(self.tmp.name), utc_loc())["years"]["2026"]
        self.assertEqual(year["voice_ms"], 900000)
        self.assertEqual(year["sessions"], 2)

    def test_voice_time_crosses_local_new_year(self):
        self._write("reporting", [
            json.dumps({"event_type": "voice_disconnect", "timestamp": "2025-12-31T22:15:00Z",
                        "duration_ms": 1800000, "guild_id": "9", "channel_id": "1"}),
        ])
        local = cd.Localizer(lambda moment: 7200)
        years = cd.parse_activity(Path(self.tmp.name), local)["years"]
        for year, day, month in [("2025", "2025-12-31", 11), ("2026", "2026-01-01", 0)]:
            data = years[year]
            self.assertEqual(data["voice_ms"], 900000)
            self.assertEqual(data["daily_voice_ms"], {day: 900000})
            self.assertEqual(data["monthly_voice_ms"][month], 900000)
            self.assertEqual(data["by_guild"]["9"], 900000)
            self.assertEqual(data["longest"]["ms"], 900000)

    def test_nonfinite_voice_metrics_do_not_break_activity(self):
        self._write("reporting", [
            json.dumps({"event_type": "voice_disconnect", "timestamp": "2026-02-05T10:00:00Z",
                        "duration_ms": 60000, "duration_speaking_ms": "nan", "duration_listening_ms": "inf"}),
        ])
        year = cd.parse_activity(Path(self.tmp.name), utc_loc())["years"]["2026"]
        self.assertEqual(year["voice_ms"], 60000)
        self.assertEqual(year["speaking_ms"] + year["listening_ms"], 0)


if __name__ == "__main__":
    unittest.main()

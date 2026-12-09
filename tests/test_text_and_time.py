"""Unit tests for timestamp localisation, tokenising and emoji counting."""
import unittest
from datetime import datetime

import checkpoint_data as cd


def athens_offset(utc_dt):
    """EU rules for Europe/Athens: +3 h from last Sunday of March 01:00 UTC
    to last Sunday of October 01:00 UTC, else +2 h."""
    y = utc_dt.year

    def last_sunday(month):
        d = datetime(y, month, 31 if month in (3, 10) else 30)
        while d.weekday() != 6:
            d = d.replace(day=d.day - 1)
        return d.replace(hour=1)

    return 3 * 3600 if last_sunday(3) <= utc_dt < last_sunday(10) else 2 * 3600


class LocalizeTest(unittest.TestCase):
    def setUp(self):
        self.loc = cd.Localizer(offset_fn=athens_offset)

    def test_space_format_is_utc(self):
        self.assertEqual(self.loc("2024-01-15 10:00:00"), "2024-01-15T12:00:00")

    def test_iso_with_fraction_and_offset(self):
        self.assertEqual(self.loc("2024-07-01T21:30:00.123000+00:00"), "2024-07-02T00:30:00")

    def test_z_suffix_and_quotes(self):
        self.assertEqual(self.loc('"2026-03-01T19:00:00.000Z"'), "2026-03-01T21:00:00")

    def test_non_utc_offset_is_respected(self):
        self.assertEqual(self.loc("2024-01-15T12:00:00+02:00"), "2024-01-15T12:00:00")

    def test_dst_switch(self):
        # Athens switches to +3 at 2025-03-30 01:00 UTC
        self.assertEqual(self.loc("2025-03-30 00:59:00"), "2025-03-30T02:59:00")
        self.assertEqual(self.loc("2025-03-30 01:01:00"), "2025-03-30T04:01:00")

    def test_new_year_rollover(self):
        self.assertEqual(self.loc("2025-12-31 22:30:00"), "2026-01-01T00:30:00")

    def test_empty_and_garbage(self):
        self.assertEqual(self.loc(""), "")
        self.assertEqual(self.loc(None), "")
        self.assertEqual(self.loc("yesterday"), "yesterday")

    def test_system_localizer_produces_iso(self):
        out = cd.Localizer()("2024-01-15 10:00:00")
        self.assertRegex(out, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")

    def test_tz_label(self):
        self.assertRegex(cd.tz_label(), r"^UTC[+-]\d\d:\d\d")


class TokenizeTest(unittest.TestCase):
    def test_urls_mentions_and_custom_emoji_are_stripped(self):
        toks = cd.tokenize("δες αυτό https://www.youtube.com/watch?v=abc <@123456> "
                           "<#987654> <:pepe:112233> καλημέρα")
        self.assertNotIn("https", toks)
        self.assertNotIn("youtube", toks)
        self.assertNotIn("pepe", toks)
        self.assertIn("καλημέρα", toks)
        self.assertIn("δες", toks)

    def test_stop_words_short_and_digits_removed(self):
        self.assertEqual(cd.tokenize("και το the 2024 ok"), [])

    def test_word_count(self):
        self.assertEqual(cd.word_count("hello there https://x.com/a <@1>"), 2)
        self.assertEqual(cd.word_count(""), 0)


class EmojiTest(unittest.TestCase):
    def test_runs_are_split(self):
        self.assertEqual(cd.find_emoji("😂😂😂"), ["😂", "😂", "😂"])

    def test_skin_tone_zwj_and_flags(self):
        self.assertEqual(cd.find_emoji("👍🏽 ok 👨‍👩‍👧 🇬🇷"), ["👍🏽", "👨‍👩‍👧", "🇬🇷"])

    def test_variation_selector_is_normalised(self):
        self.assertEqual(cd.find_emoji("❤️ ❤"), ["❤️", "❤️"])

    def test_custom_emoji(self):
        self.assertEqual(cd.find_emoji("ναι <:pepe:112233> <a:dance:4455>"),
                         ["<:pepe:112233>", "<a:dance:4455>"])

    def test_greek_text_is_not_emoji(self):
        self.assertEqual(cd.find_emoji("καλημέρα → ★ ©"), [])


class TextFeaturesTest(unittest.TestCase):
    def test_laugh(self):
        for s in ("χαχαχα", "ΧΑΧΑΧΑ τέλειο", "lol", "xD", "hahaha", "😂"):
            self.assertTrue(cd.is_laugh(s), s)
        for s in ("χαρά", "hello", "lollipop"):
            self.assertFalse(cd.is_laugh(s), s)

    def test_question(self):
        self.assertTrue(cd.is_question("πάμε για καφέ;"))
        self.assertTrue(cd.is_question("ready?"))
        self.assertFalse(cd.is_question("ok"))

    def test_caps(self):
        self.assertTrue(cd.is_caps("ΤΙ ΛΕΣ ΤΩΡΑ"))
        self.assertFalse(cd.is_caps("OK"))
        self.assertFalse(cd.is_caps("Τι λες"))

    def test_domains(self):
        self.assertEqual(cd.link_domains("a https://www.youtube.com/x b https://youtu.be/y "
                                         "http://m.twitter.com/z https://tenor.com/view/q"),
                         ["youtube.com", "youtube.com", "x.com", "tenor.com"])


if __name__ == "__main__":
    unittest.main()

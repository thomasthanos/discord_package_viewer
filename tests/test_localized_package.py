"""Verify that localized paths preserve the data read from a Discord export."""

import contextlib
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path

from discord_package import discover_layout, inspect_zip
from generate_discord_viewer import run_generation
from tests.make_fake_package import build


GREEK = {
    "Account": "Λογαριασμός",
    "Messages": "Μηνύματα",
    "Servers": "Διακομιστές",
    "Activity": "Δραστηριότητα",
    "Activities": "Δραστηριότητες",
    "Ads": "Διαφημίσεις",
    "Support_Tickets": "Αιτήματα υποστήριξης",
}


def write_zip(source, destination, names=None, wrapper=""):
    names = names or {}
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob("*")):
            if path.is_file():
                section, *rest = path.relative_to(source).parts
                entry = "/".join([names.get(section, section), *rest])
                archive.write(path, f"{wrapper}/{entry}" if wrapper else entry)


def payload(html, key):
    return json.loads(re.search(rf"const {key}\s*=\s*(.*?);\n", html).group(1))


class LocalizedPackageTest(unittest.TestCase):
    def test_greek_zip_has_the_same_recap_as_the_english_zip(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source"
            build(source)
            english = root / "english.zip"
            greek = root / "greek.zip"
            write_zip(source, english)
            write_zip(source, greek, GREEK, wrapper="Πακέτο δεδομένων")
            self.assertEqual(inspect_zip(english), inspect_zip(greek))

            # A user may already have an unpacked directory with the ZIP's name.
            adjacent = root / "greek"
            adjacent.mkdir()
            sentinel = adjacent / "keep.txt"
            sentinel.write_text("existing files", encoding="utf-8")
            viewers = []
            for archive in (english, greek):
                out = archive.with_suffix(".html")
                with contextlib.redirect_stdout(io.StringIO()):
                    run_generation(str(archive), str(out), offline=True)
                viewers.append(out.read_text(encoding="utf-8"))
            self.assertEqual(tuple(adjacent.iterdir()), (sentinel,))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "existing files")
            for key in ("CHECKPOINT", "STATS", "CHANNELS", "HEATMAP", "GAMES", "POKER"):
                self.assertEqual(payload(viewers[0], key), payload(viewers[1], key), key)
            year = payload(viewers[1], "CHECKPOINT")["data"]["2026"]
            self.assertEqual(year["voice"]["ms"] / 3600000, 81.5)
            self.assertEqual(year["msgs"], 1045)

    def test_discovery_uses_structure_for_unlisted_names(self):
        paths = [
            ("wrapper", "Profile export", "user.json"),
            ("wrapper", "Conversation history", "index.json"),
            ("wrapper", "Conversation history", "c123", "messages.json"),
            ("wrapper", "Server history", "index.json"),
            ("wrapper", "Server history", "123", "channels.json"),
            ("wrapper", "Analytics history", "reporting", "events-2026.json"),
        ]
        layout = discover_layout(paths)
        self.assertEqual(layout.root, ("wrapper",))
        self.assertEqual(layout.sections, {
            "Account": "Profile export", "Messages": "Conversation history",
            "Servers": "Server history", "Activity": "Analytics history",
        })

    def test_empty_localized_messages_index_is_distinct_from_servers(self):
        layout = discover_layout([
            ("Konto", "user.json"),
            ("Nachrichten", "index.json"),
            ("Server", "index.json"),
        ])
        self.assertEqual(layout.sections["Messages"], "Nachrichten")
        self.assertEqual(layout.sections["Servers"], "Server")

    def test_zip_with_two_accounts_in_separate_exports_is_ambiguous(self):
        with self.assertRaisesRegex(ValueError, "multiple Discord packages"):
            discover_layout([(root, *parts)
                             for root in ("first", "second")
                             for parts in (("Account", "user.json"), ("Messages", "index.json"))])

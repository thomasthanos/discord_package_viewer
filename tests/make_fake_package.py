"""Build a small but realistic fake Discord data package for tests.

Covers the awkward cases the viewer must survive: three years of messages,
timestamps around the EU daylight-saving switch and around midnight UTC,
two timestamp formats, a group DM with a null index label, a channel whose
name contains " in ", a blocked user with lots of traffic, and Activity
events duplicated across folders (including Go Live "stream" duplicates).

Usage:  py tests/make_fake_package.py <output_dir>
"""
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

DISCORD_EPOCH_MS = 1420070400000
_seq = [0]


def snow(dt):
    """Discord snowflake for a UTC datetime (unique per call)."""
    _seq[0] += 1
    ms = int(dt.replace(tzinfo=timezone.utc).timestamp() * 1000)
    return str(((ms - DISCORD_EPOCH_MS) << 22) + (_seq[0] % 4096))


def utc(y, m, d, H=12, M=0, S=0):
    return datetime(y, m, d, H, M, S)


SELF_ID = snow(utc(2017, 5, 1))
PEOPLE = {
    "alice": {"id": snow(utc(2016, 1, 1)), "global_name": "Alice", "type": "FRIEND"},
    "bob":   {"id": snow(utc(2016, 2, 1)), "global_name": "Bob",   "type": "FRIEND"},
    "carol": {"id": snow(utc(2016, 3, 1)), "global_name": "Carol", "type": "FRIEND"},
    "dave":  {"id": snow(utc(2016, 4, 1)), "global_name": None,    "type": "FRIEND"},
    "eve":   {"id": snow(utc(2016, 5, 1)), "global_name": "Eve",   "type": "BLOCKED"},
}
GUILD_COOL = snow(utc(2018, 1, 1))
GUILD_VOICE = snow(utc(2018, 2, 1))
VOICE_CH = snow(utc(2018, 2, 2))

TEXTS = [
    "καλημέρα τι κάνεις", "χαχαχα τέλειο", "lol same", "πάμε για καφέ αύριο;",
    "ΤΙ ΛΕΣ ΤΩΡΑ", "δες αυτό https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://tenor.com/view/cat-dance-123456789", "😂😂😂", "👍🏽 ok",
    "<:pepe:112233445566778899> ναι", "<@{alice}> έλα στο call",
    "Σήμερα έγραψα έναν πολύ μεγάλο παράγραφο για να δοκιμάσουμε τον "
    "μετρητή των μεγάλων μηνυμάτων, γιατί ο novelist πρέπει να έχει υλικό.",
    "gg wp", "xD", "ποιος παίζει απόψε;", "🇬🇷 🎉", "👨‍👩‍👧 family",
]


def _msg(rng, dt, iso):
    text = rng.choice(TEXTS).replace("{alice}", PEOPLE["alice"]["id"])
    if iso:
        ts = dt.strftime("%Y-%m-%dT%H:%M:%S") + ".123000+00:00"
        return {"ID": snow(dt), "Timestamp": ts, "Contents": text, "Attachments": ""}
    ts = dt.strftime("%Y-%m-%d %H:%M:%S")
    att = ""
    if rng.random() < 0.05:
        att = "https://cdn.discordapp.com/attachments/1/2/photo.png"
    return {"ID": snow(dt), "Timestamp": ts, "Contents": text, "Attachments": att}


def _spread(rng, n, start, end):
    """n random datetimes between start and end (UTC)."""
    span = (end - start).total_seconds()
    return sorted(start + timedelta(seconds=rng.random() * span) for _ in range(n))


def build(root):
    root = Path(root)
    rng = random.Random(42)
    (root / "Account").mkdir(parents=True, exist_ok=True)
    (root / "Messages").mkdir(parents=True, exist_ok=True)

    # ── Account/user.json ──
    rels = []
    for uname, p in PEOPLE.items():
        rels.append({
            "id": p["id"], "type": p["type"], "nickname": None,
            "user": {"id": p["id"], "username": uname, "global_name": p["global_name"],
                     "avatar": "a1b2c3d4e5f6" if uname == "alice" else None},
        })
    user = {
        "id": SELF_ID, "username": "tester", "global_name": "Tester",
        "email": "tester@example.com", "avatar_hash": None, "flags": [],
        "relationships": rels,
        "notes": {PEOPLE["bob"]["id"]: "owes me pizza"},
        "connections": [{"type": "spotify", "name": "tester", "verified": True}],
        "user_sessions": [
            {"user_data": {"creation_time": "2026-01-02T10:00:00Z",
                           "approx_last_used_time": "2026-12-01T09:00:00Z",
                           "client_info": {"os": "Windows", "platform": "Discord Client",
                                           "ip": "85.73.12.34"},
                           "is_mfa": True}},
            {"user_data": {"creation_time": "2025-06-10T10:00:00Z",
                           "approx_last_used_time": "2026-11-20T09:00:00Z",
                           "client_info": {"os": "Android", "platform": "Discord Android",
                                           "ip": "2a02:587:1234:5678::1"},
                           "is_mfa": False}},
        ],
        "user_activity_application_statistics": [
            {"application_id": "356875570916753438", "total_duration": 720000,
             "last_played_at": "2026-11-01T20:00:00Z", "first_played_at": "2023-01-01T20:00:00Z"},
            {"application_id": "432980957394370572", "total_duration": 90000,
             "last_played_at": "2025-03-01T20:00:00Z", "first_played_at": "2024-01-01T20:00:00Z"},
            {"application_id": "401518684763586560", "total_duration": 30,
             "last_played_at": "2026-02-01T20:00:00Z"},
        ],
        "guild_memberships": [],
        "current_orbs_balance": 120,
    }
    (root / "Account" / "user.json").write_text(json.dumps(user), encoding="utf-8")

    # ── Messages ──
    index = {}
    channels = []  # (cid, label, channel_json, datetimes, iso)

    def add(label, chjson, dts, iso=False):
        cid = snow(utc(2019, 1, 1))
        chjson = dict(chjson, id=cid)
        channels.append((cid, label, chjson, dts, iso))

    def dm(name, n, start, end, iso=False):
        p = PEOPLE[name]
        add(f"Direct Message with {name}#0",
            {"type": 1, "recipients": [SELF_ID, p["id"]]},
            _spread(rng, n, start, end), iso)

    dm("alice", 300, utc(2024, 1, 1), utc(2026, 12, 5), iso=True)
    dm("bob", 120, utc(2024, 3, 1), utc(2026, 11, 30))
    dm("carol", 60, utc(2025, 1, 1), utc(2026, 10, 1))
    dm("dave", 40, utc(2026, 1, 1), utc(2026, 6, 1))
    dm("eve", 500, utc(2026, 1, 1), utc(2026, 12, 1))       # blocked, very chatty
    # Group DM: null label in index.json, name only in channel.json
    add(None, {"type": 3, "name": "the squad",
               "recipients": [SELF_ID, PEOPLE["alice"]["id"], PEOPLE["bob"]["id"],
                              PEOPLE["carol"]["id"]]},
        _spread(rng, 150, utc(2025, 6, 1), utc(2026, 12, 4)))
    # Server channels
    add("general in Cool Server",
        {"type": 0, "name": "general", "guild": {"id": GUILD_COOL, "name": "Cool Server"}},
        _spread(rng, 400, utc(2024, 1, 1), utc(2026, 12, 5)), iso=True)
    add("memes in Cool Server",
        {"type": 0, "name": "memes", "guild": {"id": GUILD_COOL, "name": "Cool Server"}},
        _spread(rng, 80, utc(2025, 1, 1), utc(2026, 9, 1)))
    add("hang in there in Voice Hangout",
        {"type": 0, "name": "hang in there",
         "guild": {"id": GUILD_VOICE, "name": "Voice Hangout"}},
        _spread(rng, 90, utc(2026, 2, 1), utc(2026, 11, 1)))

    # Edge timestamps on Alice's DM: DST switch (2025-03-30 01:00 UTC) and late UTC evening
    edge = [utc(2025, 3, 30, 0, 59, 0), utc(2025, 3, 30, 1, 1, 0),
            utc(2025, 10, 26, 0, 30, 0), utc(2025, 12, 31, 22, 30, 0)]
    cid0, label0, ch0, dts0, iso0 = channels[0]
    channels[0] = (cid0, label0, ch0, sorted(dts0 + edge), iso0)

    for cid, label, chjson, dts, iso in channels:
        index[cid] = label
        d = root / "Messages" / f"c{cid}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "channel.json").write_text(json.dumps(chjson), encoding="utf-8")
        msgs = [_msg(rng, dt, iso) for dt in dts]
        msgs.reverse()  # real exports list newest first
        (d / "messages.json").write_text(json.dumps(msgs, ensure_ascii=False), encoding="utf-8")
    (root / "Messages" / "index.json").write_text(json.dumps(index), encoding="utf-8")

    # ── Servers ──
    (root / "Servers").mkdir(exist_ok=True)
    (root / "Servers" / "index.json").write_text(
        json.dumps({GUILD_COOL: "Cool Server", GUILD_VOICE: "Voice Hangout"}), encoding="utf-8")

    # ── Activity (NDJSON, duplicated across folders) ──
    events = []
    eid = [0]

    def ev(etype, dt, **fields):
        eid[0] += 1
        e = {"event_type": etype, "event_id": f"evt-{eid[0]:06d}",
             "timestamp": '"' + dt.strftime("%Y-%m-%dT%H:%M:%S") + '.000Z"'}
        e.update(fields)
        events.append(e)

    alice_dm = channels[0][0]
    bob_dm = channels[1][0]
    eve_dm = channels[4][0]
    for i in range(10):   # 10 h with Alice in 2026
        ev("voice_disconnect", utc(2026, 3, 1 + i, 19), channel_id=alice_dm, guild_id=None,
           channel_type=1, duration=3600000, duration_speaking_ms=1200000,
           duration_listening_ms=2400000)
    for i in range(5):    # 5 h with Alice in 2025
        ev("voice_disconnect", utc(2025, 5, 1 + i, 19), channel_id=alice_dm, guild_id=None,
           channel_type=1, duration=3600000)
    for i in range(3):    # 1.5 h with Bob in 2026
        ev("voice_disconnect", utc(2026, 4, 1 + i, 19), channel_id=bob_dm, guild_id=None,
           channel_type=1, duration=1800000)
    for i in range(20):   # 40 h with blocked Eve in 2026
        ev("voice_disconnect", utc(2026, 6, 1 + i, 19), channel_id=eve_dm, guild_id="0",
           channel_type=1, duration=7200000)
    for i in range(15):   # 30 h in a server voice channel + Go Live duplicates (excluded)
        ev("voice_disconnect", utc(2026, 8, 1 + i, 20), channel_id=VOICE_CH,
           guild_id=GUILD_VOICE, channel_type=2, duration=7200000, context="default")
        ev("voice_disconnect", utc(2026, 8, 1 + i, 20, 5), channel_id=VOICE_CH,
           guild_id=GUILD_VOICE, channel_type=2, duration=3600000, context="stream")
    for i in range(4):    # 2024-06 only has leave_voice_channel → 4 h fallback
        ev("leave_voice_channel", utc(2024, 6, 1 + i, 20), channel_id=VOICE_CH,
           guild_id=GUILD_COOL, duration=3600000)
    for i in range(3):    # also present in a month that has voice_disconnect → ignored
        ev("leave_voice_channel", utc(2026, 8, 1 + i, 20), channel_id=VOICE_CH,
           guild_id=GUILD_VOICE, duration=60000)
    for i in range(3):
        ev("video_stream_ended", utc(2026, 8, 1 + i, 21), duration=1800, context="stream")
    for i in range(30):
        ev("voice_connection_success", utc(2026, 3, 1, 19) + timedelta(hours=i))
    for i in range(300):
        ev("app_opened", utc(2026, 1, 1) + timedelta(hours=i * 7))
    for i in range(200):
        ev("app_opened", utc(2025, 1, 1) + timedelta(hours=i * 9))
    for i in range(50):
        ev("add_reaction", utc(2026, 5, 1) + timedelta(hours=i))
    ev("voice_disconnect", utc(2026, 9, 9, 9), channel_id=VOICE_CH, guild_id=GUILD_VOICE,
       channel_type=2, duration=-5)                                   # bogus → dropped
    ev("voice_disconnect", utc(2026, 9, 10, 9), channel_id=VOICE_CH, guild_id=GUILD_VOICE,
       channel_type=2, duration=200 * 3600 * 1000)                    # > 24 h → dropped

    lines = [json.dumps(e) for e in events]
    rep = root / "Activity" / "reporting"
    tns = root / "Activity" / "tns"
    rep.mkdir(parents=True, exist_ok=True)
    tns.mkdir(parents=True, exist_ok=True)
    (rep / "events-2026-00000-of-00001.json").write_text(
        "\n".join(lines) + "\n{not json at all\n", encoding="utf-8")
    # tns repeats every other event (same event_id) → must be deduplicated
    (tns / "events-2026-00000-of-00001.json").write_text(
        "\n".join(lines[::2]), encoding="utf-8")

    # ── Activities / poker ──
    pk = root / "Activities" / "832012774040141894" / "poker"
    pk.mkdir(parents=True, exist_ok=True)
    (pk / "poker.json").write_text(json.dumps({"global_stats": {
        "games_played": 12, "games_won": 3, "pvp_games_played": 8, "bot_games_played": 4,
        "biggest_pot": 5400, "most_chips": 9000, "chip_reserve": 1200, "all_ins": 6,
        "folds": 30, "play_time": 7200, "emoted": 4}}), encoding="utf-8")

    # ── Billing (Nitro) ──
    bill = root / "Account" / "user_data_exports" / "discord_billing"
    bill.mkdir(parents=True, exist_ok=True)
    (bill / "entitlements.json").write_text(json.dumps({"records": [
        {"sku_id": "521847234246082599", "starts_at": "2025-02-01T10:00:00Z",
         "ends_at": "2025-03-01T10:00:00Z", "subscription_plan_id": "511651880837840896"}]}),
        encoding="utf-8")
    return {"self_id": SELF_ID, "people": PEOPLE, "channels": [c[0] for c in channels],
            "guild_cool": GUILD_COOL, "guild_voice": GUILD_VOICE, "voice_ch": VOICE_CH}


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "fake_package")
    info = build(out)
    print(f"Fake package written to {out.resolve()}")

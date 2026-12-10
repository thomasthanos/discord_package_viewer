"""Data helpers for the Discord Archive Viewer's Checkpoint (yearly recap).

Pure functions and small classes only: nothing here imports the main module
or touches global state, so everything can be unit-tested in isolation.
The main script feeds messages through these while it loads the package.
"""
import json
import re
import time
from datetime import datetime, timedelta, timezone

# ─── TIME ──────────────────────────────────────────────────────────────

_TS_RE = re.compile(
    r'(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:[.,]\d+)?\s*(Z|[+-]\d\d:?\d\d)?')


def system_offset(utc_naive):
    """Seconds east of UTC for this machine's time zone at a UTC moment."""
    try:
        aware = utc_naive.replace(tzinfo=timezone.utc).astimezone()
        return int(aware.utcoffset().total_seconds())
    except (OSError, OverflowError, ValueError):
        return -time.timezone


class Localizer:
    """Turn Discord's UTC timestamps into local 'YYYY-MM-DDTHH:MM:SS'.

    Accepts 'YYYY-MM-DD HH:MM:SS', ISO 'T' forms, fractions, 'Z' or '+hh:mm'
    offsets and the quoted strings used in Activity events. The local offset
    is cached per UTC hour, so daylight-saving changes are honoured without
    paying for a time-zone lookup on every message. Unparseable input is
    returned unchanged; empty input becomes ''.
    """

    def __init__(self, offset_fn=None):
        self.offset_fn = offset_fn or system_offset
        self._cache = {}

    def to_datetime(self, ts):
        """Local naive datetime for a timestamp, or None."""
        if not ts:
            return None
        m = _TS_RE.match(str(ts).strip().strip('"'))
        if not m:
            return None
        try:
            dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                          int(m.group(4)), int(m.group(5)), int(m.group(6) or 0))
        except ValueError:
            return None
        tz = m.group(7)
        if tz and tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            dt -= timedelta(seconds=sign * (int(tz[1:3]) * 3600 + int(tz[-2:]) * 60))
        key = (dt.year, dt.month, dt.day, dt.hour)
        off = self._cache.get(key)
        if off is None:
            off = self._cache[key] = self.offset_fn(datetime(*key))
        return dt + timedelta(seconds=off)

    def __call__(self, ts):
        if not ts:
            return ""
        dt = self.to_datetime(ts)
        if dt is None:
            return str(ts)
        return (f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}"
                f"T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}")


def tz_label():
    """Human label for the time zone used during generation, e.g. 'UTC+02:00 (EET)'."""
    now = datetime.now().astimezone()
    secs = int(now.utcoffset().total_seconds())
    sign = "+" if secs >= 0 else "-"
    secs = abs(secs)
    label = f"UTC{sign}{secs // 3600:02d}:{secs % 3600 // 60:02d}"
    name = now.tzname() or ""
    return f"{label} ({name})" if name and name not in label else label


# ─── TEXT ──────────────────────────────────────────────────────────────

STOP_WORDS = set("""
α αι αλλά αν και κι αντί από αρα αρά αυτά αυτές αυτοί αυτό αυτός αφού γι για
γιατί γιατι γύρω δε δεν δηλαδή διότι εαν εγώ ειμαι εiμαι εκεί εκτός εκτος
ελπίζω εναν ενώ εξ εξαιτίας εξαιτιας επί επε επι εστω εφόσον εφοσον εως
ή ήδη ημας ήταν θα θέλω θελω ι ιδία ιι ιίι ιν ιναι ια ιία
καθ καθε κατά κατω κει κεινος κιόλας κιολας κοντά κοντα
μα μαζί μαζι με μεν μεντα μέσα μέσω μετά μη μην μπρος μπρoς
να ναι ντε ντα παρά παρα περί περι πια πλαι ποιος που πρίν
πριν πριτο προ πρός προς σαν σε στα στη στην στης στο στον
σύμφωνα τα τελικά τελικα τες τηλ τι τιποτα τιποτε τον τος
τότε τοτε του τους τύπου τωρα τώρα υπαρχω υπο ύστερα υστερα
φυσικά φυσικα χωρίς χωρις ω ως
a an and are as at be been being but by can did do does for from
had has have i if in is it its me my no not of on or so that the
their them they this to up was we with you your
""".lower().split())

_URL_RE = re.compile(r'https?://\S+|www\.\S+', re.I)
_MENTION_RE = re.compile(r'<(?:@[!&]?|#)\d+>')
_CUSTOM_EMOJI_RE = re.compile(r'<a?:\w+:\d+>')
_WORD_SPLIT_RE = re.compile(r"[^\w\s]")


def _strip_tokens(text):
    if "http" in text or "www." in text:
        text = _URL_RE.sub(" ", text)
    if "<" in text:
        text = _MENTION_RE.sub(" ", text)
        text = _CUSTOM_EMOJI_RE.sub(" ", text)
    return text


def tokenize(text):
    """Words for the word cloud: no URLs, mentions, custom emoji, stop words,
    numbers or tokens shorter than three characters."""
    if not text:
        return []
    words = _WORD_SPLIT_RE.sub(" ", _strip_tokens(text).lower()).split()
    return [w for w in words if len(w) >= 3 and w not in STOP_WORDS and not w.isdigit()]


def word_count(text):
    """Number of words actually written (URLs and mentions don't count)."""
    if not text:
        return 0
    return len(_strip_tokens(text).split())


# Emoji: single code points from the emoji blocks, optional VS16 and skin
# tone, joined by ZWJ; flags are pairs of regional indicators. ★/☆ and other
# plain typographic symbols are deliberately left out.
_EMOJI_BASE = ('[‼⁉™ℹ↔-↙↩↪⌚⌛⌨'
               '⏏⏩-⏳⏸-⏺Ⓜ▪▫▶◀◻-◾'
               '☀-☄☇-➿⤴⤵⬅-⬇⬛⬜⭐⭕'
               '〰〽㊗㊙'
               '\U0001F004\U0001F0CF\U0001F170-\U0001F251'
               '\U0001F300-\U0001F64F\U0001F680-\U0001F6FF\U0001F700-\U0001F7FF'
               '\U0001F900-\U0001F9FF\U0001FA00-\U0001FAFF]')
_ONE_EMOJI = _EMOJI_BASE + '️?[\U0001F3FB-\U0001F3FF]?'
_EMOJI_SEQ_RE = re.compile(
    r'<a?:\w+:\d+>'
    '|[\U0001F1E6-\U0001F1FF]{2}'
    '|' + _ONE_EMOJI + '(?:‍' + _ONE_EMOJI + ')*')


def find_emoji(text):
    """Every emoji in the text, one entry per emoji (runs are split).
    Custom server emoji are returned in their '<:name:id>' form."""
    if not text:
        return []
    out = []
    for tok in _EMOJI_SEQ_RE.findall(text):
        if tok[0] != "<":
            bare = tok.replace("️", "")
            if len(bare) == 1 and ord(bare) < 0x10000:
                tok = bare + "️"          # text-default symbols render as emoji
        out.append(tok)
    return out


_LAUGH_RE = re.compile(
    r'(?:χα){2,}|(?:χε){2,}|(?:xa){2,}|(?:ha){2,}|(?:he){3,}|\bl+o+l+\b|\blmf?ao+\b'
    r'|\bx+d+\b|\brofl\b|\U0001F602|\U0001F923|\U0001F606|\U0001F639', re.I)


def is_laugh(text):
    return bool(text) and _LAUGH_RE.search(text) is not None


def is_question(text):
    return bool(text) and text.rstrip().endswith(("?", ";", ";"))


def is_caps(text):
    if not text or len(text) < 5 or not text.isupper():
        return False
    return sum(1 for ch in text if ch.isalpha()) >= 4


_HOST_RE = re.compile(r'https?://([^/\s?#:]+)', re.I)
_HOST_ALIASES = {"youtu.be": "youtube.com", "twitter.com": "x.com",
                 "fxtwitter.com": "x.com", "vxtwitter.com": "x.com",
                 "discordapp.com": "discord.com", "media.discordapp.net": "discord.com",
                 "cdn.discordapp.com": "discord.com"}


def link_domains(text):
    """Normalised host names of every link in the text."""
    if not text or "http" not in text:
        return []
    out = []
    for host in _HOST_RE.findall(text):
        host = host.lower()
        for pre in ("www.", "m.", "mobile."):
            if host.startswith(pre):
                host = host[len(pre):]
        out.append(_HOST_ALIASES.get(host, host))
    return out


# ─── ACTIVITY EVENTS (Activity/<folder>/events-*.json) ─────────────────

# Events we count per year (cheap: regex on the raw line, no JSON parse).
COUNTED_EVENTS = (
    "app_opened", "add_reaction", "join_call", "start_call", "message_edited",
    "message_deleted", "slash_command_used", "application_command_used",
    "notification_clicked", "send_message", "session_start", "join_voice_channel",
    "voice_connection_success",
)
_VOICE_EVENTS = (b'"voice_disconnect"', b'"leave_voice_channel"', b'"video_stream_ended"')
_ET_RE = re.compile(rb'"event_type"\s*:\s*"([A-Za-z0-9_]+)"')
_EVTS_RE = re.compile(
    rb'"(?:timestamp|client_track_timestamp|day_pt)"\s*:\s*"(?:\\")?([0-9][0-9:.TZ +-]{9,40}?)(?:\\")?"')
_MAX_SESSION_MS = 24 * 3600 * 1000
_DM_GUILD = (None, "", "0", 0)


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _first_ms(d, ms_keys, sec_keys):
    """First positive duration found: *_ms keys are milliseconds, the rest seconds."""
    for k in ms_keys:
        v = _num(d.get(k))
        if v:
            return v
    for k in sec_keys:
        v = _num(d.get(k))
        if v:
            return v * 1000
    return 0.0


def _activity_files(pkg_path):
    for name in ("Activity", "activity"):
        root = pkg_path / name
        if root.is_dir():
            for fp in sorted(root.rglob("*.json")):
                rel = fp.relative_to(root).parts
                yield (rel[0] if len(rel) > 1 else ""), fp
            return


def _new_year():
    return {"voice_ms": 0, "sessions": 0, "longest": None, "speaking_ms": 0, "listening_ms": 0,
            "stream_ms": 0, "streams": 0, "by_guild": {}, "by_channel": {}, "dm_calls": {},
            "events": {}, "monthly_voice_ms": [0] * 12}


def parse_activity(pkg_path, localize, progress=None):
    """Scan every Activity sub-folder once.

    Returns {"folders", "files", "duplicates", "totals", "range", "years"} where
    years[YYYY] holds voice time (total, per server, per voice channel, per DM
    call), the longest session, speaking/listening split, Go Live time and
    per-year counts of COUNTED_EVENTS. Folders overlap heavily, so voice and
    stream events are de-duplicated by event_id and per-year counts take the
    largest count seen in any single folder. Per month, voice time comes from
    whichever of voice_disconnect / leave_voice_channel recorded more.
    """
    files = list(_activity_files(pkg_path))
    folders = sorted({f for f, _ in files if f})
    seen = set()
    dups = 0
    totals_by_folder = {}          # folder → {etype: n}
    counts_by_folder = {}          # folder → {(etype, year): n}
    sessions = {}                  # (ym, source) → [session dict]
    streams = []
    tmin = tmax = None
    if progress and files:
        mb = sum(fp.stat().st_size for _, fp in files) / 1048576
        progress(f"  Activity: scanning {len(files)} files ({mb:,.0f} MB)…")

    for folder, fp in files:
        totals = totals_by_folder.setdefault(folder, {})
        counts = counts_by_folder.setdefault(folder, {})
        try:
            fh = open(fp, "rb")
        except OSError:
            continue
        with fh:
            for line in fh:
                m = _ET_RE.search(line)
                if not m:
                    continue
                etype = m.group(1).decode("ascii")
                totals[etype] = totals.get(etype, 0) + 1
                is_voice = any(tok in line for tok in _VOICE_EVENTS) and etype in (
                    "voice_disconnect", "leave_voice_channel", "video_stream_ended")
                if etype not in COUNTED_EVENTS and not is_voice:
                    continue
                tm = _EVTS_RE.search(line)
                local = localize.to_datetime(tm.group(1).decode("ascii")) if tm else None
                if local is None:
                    continue
                if tmin is None or local < tmin:
                    tmin = local
                if tmax is None or local > tmax:
                    tmax = local
                year = f"{local.year:04d}"
                if etype in COUNTED_EVENTS:
                    k = (etype, year)
                    counts[k] = counts.get(k, 0) + 1
                if not is_voice:
                    continue
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                key = d.get("event_id") or (etype, tm.group(1), d.get("channel_id"),
                                            d.get("duration"))
                if key in seen:
                    dups += 1
                    continue
                seen.add(key)
                ts = (f"{local.year:04d}-{local.month:02d}-{local.day:02d}"
                      f"T{local.hour:02d}:{local.minute:02d}:{local.second:02d}")
                if etype == "video_stream_ended":
                    if d.get("context") not in (None, "stream"):
                        continue          # camera, not Go Live
                    ms = _first_ms(d, ("duration_ms",), ("duration",))
                    if 0 < ms <= _MAX_SESSION_MS:
                        streams.append((year, ms))
                    continue
                if d.get("context") == "stream":
                    continue              # Go Live opens its own voice connection
                if etype == "voice_disconnect":
                    ms = _first_ms(d, ("duration", "duration_ms", "duration_connected_ms"),
                                   ("duration_connected",))
                else:
                    ms = _first_ms(d, ("duration", "duration_ms"), ())
                if not 0 < ms <= _MAX_SESSION_MS:
                    continue
                ctype = d.get("channel_type")
                try:
                    ctype = int(ctype) if ctype is not None else None
                except (TypeError, ValueError):
                    ctype = None
                gid = d.get("guild_id")
                sessions.setdefault((ts[:7], etype), []).append({
                    "ts": ts, "ms": ms, "cid": str(d.get("channel_id") or ""),
                    "gid": "" if gid in _DM_GUILD else str(gid),
                    "dm": gid in _DM_GUILD or ctype in (1, 3), "group": ctype == 3,
                    "speak": _first_ms(d, ("duration_speaking_ms",), ("duration_speaking",)),
                    "listen": _first_ms(d, ("duration_listening_ms",), ("duration_listening",)),
                })

    years = {}
    months = sorted({ym for ym, _ in sessions})
    for ym in months:
        a = sessions.get((ym, "voice_disconnect"), [])
        b = sessions.get((ym, "leave_voice_channel"), [])
        chosen = a if sum(s["ms"] for s in a) >= sum(s["ms"] for s in b) else b
        for s in chosen:
            y = years.setdefault(ym[:4], _new_year())
            y["voice_ms"] += s["ms"]
            y["sessions"] += 1
            y["monthly_voice_ms"][int(ym[5:7]) - 1] += s["ms"]
            y["speaking_ms"] += s["speak"]
            y["listening_ms"] += s["listen"]
            if y["longest"] is None or s["ms"] > y["longest"]["ms"]:
                y["longest"] = {"ms": s["ms"], "ts": s["ts"], "channel_id": s["cid"],
                                "guild_id": s["gid"], "dm": s["dm"]}
            if s["dm"]:
                c = y["dm_calls"].setdefault(s["cid"], {"ms": 0, "n": 0, "group": s["group"]})
                c["ms"] += s["ms"]
                c["n"] += 1
            else:
                if s["gid"]:
                    y["by_guild"][s["gid"]] = y["by_guild"].get(s["gid"], 0) + s["ms"]
                if s["cid"]:
                    c = y["by_channel"].setdefault(s["cid"], {"ms": 0, "n": 0, "gid": s["gid"]})
                    c["ms"] += s["ms"]
                    c["n"] += 1
    for year, ms in streams:
        y = years.setdefault(year, _new_year())
        y["stream_ms"] += ms
        y["streams"] += 1
    for counts in counts_by_folder.values():
        for (etype, year), n in counts.items():
            ev = years.setdefault(year, _new_year())["events"]
            ev[etype] = max(ev.get(etype, 0), n)
    totals = {}
    for t in totals_by_folder.values():
        for etype, n in t.items():
            totals[etype] = max(totals.get(etype, 0), n)
    fmt = "%Y-%m-%dT%H:%M:%S"
    return {
        "folders": folders, "files": len(files), "duplicates": dups, "totals": totals,
        "range": [tmin.strftime(fmt), tmax.strftime(fmt)] if tmin else [],
        "years": years,
    }

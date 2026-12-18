"""Data helpers for the Discord Archive Viewer's Checkpoint (yearly recap).

Pure functions and small classes only: nothing here imports the main module
or touches global state, so everything can be unit-tested in isolation.
The main script feeds messages through these while it loads the package.
"""
import json
import math
import re
import time
from bisect import bisect_left
from datetime import datetime, timedelta, timezone

from discord_package import section_path

# ─── TIME ──────────────────────────────────────────────────────────────

_TS_RE = re.compile(
    r'(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?')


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

    @staticmethod
    def to_utc(ts):
        """UTC naive datetime for a timestamp, or None."""
        if not ts:
            return None
        m = _TS_RE.match(str(ts).strip().strip('"'))
        if not m:
            return None
        try:
            dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                          int(m.group(4)), int(m.group(5)), int(m.group(6) or 0),
                          int((m.group(7) or "").ljust(6, "0")[:6]))
        except ValueError:
            return None
        tz = m.group(8)
        if tz and tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            dt -= timedelta(seconds=sign * (int(tz[1:3]) * 3600 + int(tz[-2:]) * 60))
        return dt

    def from_utc(self, dt):
        key = (dt.year, dt.month, dt.day, dt.hour)
        off = self._cache.get(key)
        if off is None:
            off = self._cache[key] = self.offset_fn(datetime(*key))
        return dt + timedelta(seconds=off)

    def to_datetime(self, ts):
        """Local naive datetime for a timestamp, or None."""
        dt = self.to_utc(ts)
        return self.from_utc(dt) if dt is not None else None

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
# Event time, server clock first. "client_track_timestamp" comes from the
# device's own clock, which can be decades off: a phone set to 2075 once turned
# into whole Checkpoint years of its own.
_EVTS_RES = tuple(
    re.compile(rb'"' + key + rb'"\s*:\s*"(?:\\")?([0-9][0-9:.TZ +-]{9,40}?)(?:\\")?"')
    for key in (rb"timestamp", rb"client_track_timestamp", rb"day_pt"))
_DISCORD_LAUNCH = datetime(2015, 5, 1)
_MAX_SESSION_MS = 24 * 3600 * 1000
_DM_GUILD = (None, "", "0", 0)


def _num(v):
    try:
        n = float(v)
        return n if math.isfinite(n) else 0.0
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _first_ms(d, ms_keys, sec_keys):
    """First positive duration found: *_ms keys are milliseconds, the rest seconds."""
    for k in ms_keys:
        v = _num(d.get(k))
        if v > 0:
            return v
    for k in sec_keys:
        v = _num(d.get(k))
        if v > 0:
            return v * 1000
    return 0.0


def _activity_files(pkg_path):
    for name in ("Activity", "activity"):
        root = section_path(pkg_path, name)
        if root.is_dir():
            for fp in sorted(root.rglob("*.json")):
                rel = fp.relative_to(root).parts
                yield (rel[0] if len(rel) > 1 else ""), fp
            return


def _new_year():
    return {"voice_ms": 0, "sessions": 0, "longest": None, "speaking_ms": 0, "listening_ms": 0,
            "stream_ms": 0, "streams": 0, "by_guild": {}, "by_channel": {}, "dm_calls": {},
            "events": {}, "monthly_voice_ms": [0] * 12, "daily_voice_ms": {}}


def _voice_days(localize, start, ms):
    """Split elapsed milliseconds at local midnights, including DST changes."""
    date_at = lambda offset: localize.from_utc(start + timedelta(milliseconds=offset)).date()
    cursor = 0
    last = date_at(ms - 1)
    while cursor < ms:
        day = date_at(cursor)
        if day == last:
            yield day, ms - cursor
            return
        low, high = cursor + 1, ms
        while low < high:
            middle = (low + high) // 2
            if date_at(middle) == day:
                low = middle + 1
            else:
                high = middle
        yield day, low - cursor
        cursor = low


def _merge_voice_sources(disconnects, leaves):
    # Keep one account of overlapping calls. A disjoint, identified session
    # can fill a gap even when its event type was less common that month.
    if sum(s["ms"] for s in disconnects) >= sum(s["ms"] for s in leaves):
        primary, alternate = disconnects, leaves
    else:
        primary, alternate = leaves, disconnects
    starts, ends = [], []
    for session in sorted(primary, key=lambda s: s["start"]):
        starts.append(session["start"])
        ends.append(max(ends[-1], session["end"]) if ends else session["end"])
    yield from primary
    for session in alternate:
        prior = bisect_left(starts, session["end"]) - 1
        if session["cid"] and (prior < 0 or ends[prior] <= session["start"]):
            yield session


def _event_time(line, localize, latest):
    """(local datetime, raw text) of an event's time, or (None, None) when no
    timestamp field holds a date between Discord's launch and `latest`."""
    for rx in _EVTS_RES:
        m = rx.search(line)
        if not m:
            continue
        local = localize.to_datetime(m.group(1).decode("ascii"))
        if local is not None and _DISCORD_LAUNCH <= local <= latest:
            return local, m.group(1)
    return None, None


def parse_activity(pkg_path, localize, progress=None, now=None):
    """Scan every Activity sub-folder once.

    Returns {"folders", "files", "duplicates", "totals", "range", "years"} where
    years[YYYY] holds voice time (total, per server, per voice channel, per DM
    call), the longest session, speaking/listening split, Go Live time and
    per-year counts of COUNTED_EVENTS. Folders overlap heavily, so voice and
    stream events are de-duplicated by event_id and per-year counts take the
    largest count seen in any single folder. For overlapping voice event
    types, the more complete monthly source takes precedence.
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
    latest = (now or datetime.now()) + timedelta(days=2)   # nothing can happen after the export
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
                local, raw_ts = _event_time(line, localize, latest)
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
                if not isinstance(d, dict):
                    continue
                if etype == "video_stream_ended":
                    if d.get("context") not in (None, "stream"):
                        continue          # camera, not Go Live
                    ms = _first_ms(d, ("duration_ms",), ("duration",))
                elif d.get("context") == "stream":
                    continue              # Go Live opens its own voice connection
                elif etype == "voice_disconnect":
                    ms = _first_ms(d, ("duration_ms", "duration_connected_ms", "duration"),
                                   ("duration_connected",))
                else:
                    ms = _first_ms(d, ("duration_ms", "duration"), ())
                if not 1 <= ms <= _MAX_SESSION_MS:
                    continue
                ms = int(ms)
                end = localize.to_utc(raw_ts.decode("ascii"))
                key = d.get("event_id") or (etype, end, str(d.get("channel_id") or ""), ms)
                if key in seen:
                    dups += 1
                    continue
                seen.add(key)
                if etype == "video_stream_ended":
                    streams.append((year, ms))
                    continue
                ts = local.isoformat(timespec="seconds")
                ctype = d.get("channel_type")
                try:
                    ctype = int(ctype) if ctype is not None else None
                except (TypeError, ValueError):
                    ctype = None
                gid = d.get("guild_id")
                sessions.setdefault((ts[:7], etype), []).append({
                    "ts": ts, "ms": ms, "cid": str(d.get("channel_id") or ""),
                    "start": end - timedelta(milliseconds=ms), "end": end,
                    "gid": "" if gid in _DM_GUILD else str(gid),
                    "dm": ctype in (1, 3) or (ctype not in (2, 13) and gid in _DM_GUILD),
                    "group": ctype == 3,
                    "speak": min(ms, int(_first_ms(d, ("duration_speaking_ms",), ("duration_speaking",)))),
                    "listen": min(ms, int(_first_ms(d, ("duration_listening_ms",), ("duration_listening",)))),
                })

    years = {}
    voice_sessions = 0
    months = sorted({ym for ym, _ in sessions})
    for ym in months:
        a = sessions.get((ym, "voice_disconnect"), [])
        b = sessions.get((ym, "leave_voice_channel"), [])
        for s in _merge_voice_sources(a, b):
            voice_sessions += 1
            start_local = localize.from_utc(s["start"])
            tmin = min(tmin, start_local)
            pieces = {}
            for day, ms in _voice_days(localize, s["start"], s["ms"]):
                year = str(day.year)
                y = years.setdefault(year, _new_year())
                iso_day = day.isoformat()
                y["daily_voice_ms"][iso_day] = y["daily_voice_ms"].get(iso_day, 0) + ms
                y["monthly_voice_ms"][day.month - 1] += ms
                prior_ms, _ = pieces.get(year, (0, ""))
                pieces[year] = (prior_ms + ms, iso_day)
            for year, (ms, last_day) in pieces.items():
                y = years[year]
                y["voice_ms"] += ms
                y["sessions"] += 1
                y["speaking_ms"] += round(s["speak"] * ms / s["ms"])
                y["listening_ms"] += round(s["listen"] * ms / s["ms"])
                if y["longest"] is None or ms > y["longest"]["ms"]:
                    ts = s["ts"] if last_day == s["ts"][:10] else last_day + "T23:59:59"
                    y["longest"] = {"ms": ms, "ts": ts, "channel_id": s["cid"],
                                    "guild_id": s["gid"], "dm": s["dm"]}
                if s["dm"]:
                    c = y["dm_calls"].setdefault(s["cid"], {"ms": 0, "n": 0, "group": s["group"]})
                    c["ms"] += ms
                    c["n"] += 1
                else:
                    if s["gid"]:
                        y["by_guild"][s["gid"]] = y["by_guild"].get(s["gid"], 0) + ms
                    if s["cid"]:
                        c = y["by_channel"].setdefault(s["cid"], {"ms": 0, "n": 0, "gid": s["gid"]})
                        c["ms"] += ms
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
        "years": years, "voice_sessions": voice_sessions,
    }


# ─── PER-YEAR RECAP ────────────────────────────────────────────────────

from collections import Counter, defaultdict  # noqa: E402  (kept near its users)
from datetime import date  # noqa: E402

_MENTION_ID_RE = re.compile(r'<@!?(\d+)>')
_PRUNE_AT = 300_000


def _preview(text, n=140):
    t = " ".join((text or "").split())
    return t if len(t) <= n else t[: n - 1].rstrip() + "…"


def _id_int(mid):
    return int(mid) if mid and str(mid).isdigit() else 0


def _sample_score(text):
    """How good a message is as an 'on this day' sample: prefer real sentences."""
    bare = _strip_tokens(text).strip()
    n = len(bare)
    if n < 4:
        return 1
    return n if n <= 160 else 120


class RecapAccumulator:
    """Collects per-year, per-day and per-channel numbers while messages load.

    Feed it every message once (local timestamps) via add(); it never keeps
    message bodies except short previews for samples, so memory stays small.
    """

    def __init__(self):
        self.ch_month = Counter()               # (channel id, 'YYYY-MM') → n
        self.day_ch = defaultdict(Counter)      # 'YYYY-MM-DD' → Counter(channel id)
        self.years = {}
        self.otd = {}                           # ('MM-DD', 'YYYY') → [n, score, sample]
        self._wd = {}

    def _year(self, y):
        yr = self.years.get(y)
        if yr is None:
            yr = self.years[y] = {
                "msgs": 0, "text_msgs": 0, "chars": 0, "words": 0,
                "hours": [0] * 24, "weekdays": [0] * 7, "monthly": [0] * 12,
                "word_freq": Counter(), "emoji": Counter(), "domains": Counter(),
                "mentions": Counter(), "laughs": 0, "questions": 0, "caps": 0,
                "links": 0, "attachments": 0, "longest": None, "first": None,
            }
        return yr

    def add(self, ts, c, a, ch_id, msg_id="", tokens=None, emoji=None, words=None):
        if not ts or len(ts) < 13:
            return
        y, day = ts[:4], ts[:10]
        self.ch_month[(ch_id, ts[:7])] += 1
        self.day_ch[day][ch_id] += 1
        yr = self._year(y)
        yr["msgs"] += 1
        try:
            yr["hours"][int(ts[11:13])] += 1
            yr["monthly"][int(ts[5:7]) - 1] += 1
        except (ValueError, IndexError):
            pass
        wd = self._wd.get(day)
        if wd is None:
            try:
                wd = date(int(y), int(ts[5:7]), int(ts[8:10])).weekday()
            except ValueError:
                wd = -1
            self._wd[day] = wd
        if wd >= 0:
            yr["weekdays"][wd] += 1
        if a:
            yr["attachments"] += len(a.split())
        key = (ts, _id_int(msg_id))
        first = yr["first"]
        if first is None or key < (first["ts"], _id_int(first["id"])):
            yr["first"] = {"ts": ts, "id": msg_id, "ch": ch_id, "preview": _preview(c or a, 160)}
        if c:
            yr["text_msgs"] += 1
            yr["chars"] += len(c)
            yr["words"] += words if words is not None else word_count(c)
            yr["word_freq"].update(tokens if tokens is not None else tokenize(c))
            yr["emoji"].update(emoji if emoji is not None else find_emoji(c))
            if is_laugh(c):
                yr["laughs"] += 1
            if is_question(c):
                yr["questions"] += 1
            if is_caps(c):
                yr["caps"] += 1
            if "http" in c:
                doms = link_domains(c)
                yr["links"] += len(doms)
                yr["domains"].update(doms)
            if "<@" in c:
                yr["mentions"].update(_MENTION_ID_RE.findall(c))
            lg = yr["longest"]
            if lg is None or len(c) > lg["len"]:
                yr["longest"] = {"len": len(c), "preview": _preview(c, 280), "ch": ch_id,
                                 "ts": ts, "id": msg_id}
            if len(yr["word_freq"]) > _PRUNE_AT:
                yr["word_freq"] = Counter({w: n for w, n in yr["word_freq"].items() if n > 1})
        o = self.otd.get((ts[5:10], y))
        if o is None:
            o = self.otd[(ts[5:10], y)] = [0, -1, None]
        o[0] += 1
        if c:
            score = _sample_score(c)
            if score > o[1]:
                o[1], o[2] = score, (_preview(c, 120), ch_id, ts, msg_id)

    def day_counts(self):
        return {d: sum(cnt.values()) for d, cnt in self.day_ch.items()}

    def heatmap(self):
        """{day: [n, [[channel id, n], …top 3]]} for every active day."""
        return {d: [sum(cnt.values()), [[c, n] for c, n in cnt.most_common(3)]]
                for d, cnt in sorted(self.day_ch.items())}

    def on_this_day(self):
        """{'MM-DD': [[year, n, preview, channel id, ts, msg id], …]} newest year first."""
        out = {}
        for (mmdd, y), (n, _, sample) in self.otd.items():
            prev, ch, ts, mid = sample or ("", "", "", "")
            out.setdefault(mmdd, []).append([int(y), n, prev, ch, ts, mid])
        for rows in out.values():
            rows.sort(key=lambda r: -r[0])
        return out

    def channel_monthly(self, ch_id, year):
        return [self.ch_month.get((ch_id, f"{year}-{m:02d}"), 0) for m in range(1, 13)]


def streaks_and_peaks(day_counts, year):
    """Longest run of consecutive active days inside `year`, the busiest day,
    and how many days had any messages."""
    days = sorted(d for d in day_counts if d.startswith(str(year)) and day_counts[d] > 0)
    best = {"len": 0, "start": "", "end": ""}
    cur, start, prev = 0, None, None
    for d in days:
        o = date.fromisoformat(d).toordinal()
        if prev is not None and o == prev + 1:
            cur += 1
        else:
            cur, start = 1, d
        if cur > best["len"]:
            best = {"len": cur, "start": start, "end": d}
        prev = o
    busiest = min(days, key=lambda d: (-day_counts[d], d)) if days else None
    return {"streak": best, "busiest": [busiest, day_counts[busiest]] if busiest else None,
            "active_days": len(days)}


MILESTONE_STEPS = (1, 1000, 10000, 50000, 100000, 250000, 500000, 1000000)


def find_milestones(day_counts, all_msgs, thresholds=MILESTONE_STEPS):
    """The 1st, 1,000th, 10,000th … message ever sent (across all channels).

    Day totals locate the day each milestone falls on; then only messages from
    those few days are collected and ordered by (time, id)."""
    total = sum(day_counts.values())
    steps = sorted(t for t in thresholds if t <= total)
    targets, cum, i = {}, 0, 0
    for d in sorted(day_counts):
        n = day_counts[d]
        while i < len(steps) and cum + n >= steps[i]:
            targets.setdefault(d, []).append((steps[i], steps[i] - cum))
            i += 1
        cum += n
    if not targets:
        return []
    bucket = defaultdict(list)
    for ch, msgs in all_msgs.items():
        for m in msgs:
            d = m.get("ts", "")[:10]
            if d in targets:
                bucket[d].append((m["ts"], _id_int(m.get("id")), ch, m))
    out = []
    for d, wanted in targets.items():
        ordered = sorted(bucket[d], key=lambda x: (x[0], x[1]))
        for n, k in wanted:
            if 0 < k <= len(ordered):
                ts, _, ch, m = ordered[k - 1]
                out.append({"n": n, "ts": ts, "ch": ch, "id": m.get("id", ""),
                            "preview": _preview(m.get("c") or m.get("a") or "", 140)})
    out.sort(key=lambda x: x["n"])
    return out


_DISCRIM_RE = re.compile(r"#\d+$")


def _is_blocked(ch, blocked, self_id=""):
    """True for a one-to-one DM with someone you blocked (or with yourself)."""
    peer = ch.get("peer") or ""
    clean = _DISCRIM_RE.sub("", ch.get("name", "")).strip().lower()
    return bool((peer and (peer == str(self_id) or peer in blocked)) or clean in blocked)


def rank_people(year, recap, act_year, channels, blocked=(), self_id="", user_map=None,
                weight=1.0, limit=10):
    """Who you interacted with most in `year`: your DM messages plus DM call
    minutes (× weight). Blocked users and yourself are left out. Group chats
    are ranked separately. Returns (people, groups)."""
    user_map = user_map or {}
    y = str(year)
    calls = (act_year or {}).get("dm_calls", {})
    people, groups = [], []
    for ch in channels:
        if ch.get("type") != "DM":
            continue
        n = sum(recap.channel_monthly(ch["id"], y))
        call = calls.get(ch["id"], {})
        cms = call.get("ms", 0)
        if not n and not cms:
            continue
        score = round(n + cms / 60000 * weight, 2)
        if ch.get("group"):
            groups.append({"ch": ch["id"], "name": ch["name"], "msgs": n, "call_ms": cms,
                           "calls": call.get("n", 0), "members": len(ch.get("members") or []) + 1,
                           "score": score})
            continue
        if _is_blocked(ch, blocked, self_id):
            continue
        peer = ch.get("peer") or ""
        clean = _DISCRIM_RE.sub("", ch.get("name", "")).strip()
        people.append({"ch": ch["id"], "id": peer, "name": user_map.get(peer) or clean or "?",
                       "msgs": n, "call_ms": cms, "calls": call.get("n", 0), "score": score,
                       "since": (ch.get("first_ts") or "")[:10]})
    key = lambda p: (-p["score"], -p["msgs"], p["name"].lower(), p["ch"])  # noqa: E731
    people.sort(key=key)
    groups.sort(key=key)
    return people[:limit], groups[:3]


def _year_span(year, data_start, data_end):
    start = max(f"{year}-01-01", data_start or f"{year}-01-01")
    end = min(f"{year}-12-31", data_end or f"{year}-12-31")
    return start, end


def build_checkpoint(recap, activity, channels, *, servers_idx=None, server_channels=None,
                     user_map=None, blocked=(), self_id="", games=(), data_start="",
                     data_end=""):
    """Everything the Checkpoint slides need, per year, as plain JSON."""
    servers_idx = {str(k): v for k, v in (servers_idx or {}).items()}
    user_map = user_map or {}
    act_years = (activity or {}).get("years", {})
    by_id = {c["id"]: c for c in channels}
    day_counts = recap.day_counts()
    years = sorted(set(recap.years) | {y for y, v in act_years.items() if v.get("sessions")})
    ch_names = {}
    for gid, chs in (server_channels or {}).items():
        for c in chs if isinstance(chs, list) else []:
            if isinstance(c, dict) and c.get("id"):
                ch_names[str(c["id"])] = c.get("name", "")
    for c in channels:
        ch_names.setdefault(c["id"], c["name"])

    data = {}
    for y in years:
        yr = recap.years.get(y) or recap._year(y)
        act = act_years.get(y, {})
        start, end = _year_span(y, data_start, data_end)
        peaks = streaks_and_peaks(day_counts, y)
        people, groups = rank_people(y, recap, act, channels, blocked, self_id, user_map)

        # servers: messages per guild + voice time per guild
        srv = {}
        for c in channels:
            if c.get("type") != "SERVER" or not (c.get("gid") or c.get("server")):
                continue
            n = sum(recap.channel_monthly(c["id"], y))
            if not n:
                continue
            key = c.get("gid") or "name:" + c["server"]
            s = srv.setdefault(key, {"gid": c.get("gid", ""), "name": c["server"], "msgs": 0,
                                     "voice_ms": 0, "chs": []})
            s["msgs"] += n
            s["chs"].append(c["id"])
        for gid, ms in act.get("by_guild", {}).items():
            s = srv.setdefault(gid, {"gid": gid, "name": servers_idx.get(gid, ""), "msgs": 0,
                                     "voice_ms": 0, "chs": []})
            s["voice_ms"] += ms
            s["name"] = s["name"] or servers_idx.get(gid, "") or "Server"
        top_servers = sorted(srv.values(), key=lambda s: (-(s["msgs"] + s["voice_ms"] / 60000),
                                                         s["name"]))[:5]
        spark = {}
        for s in top_servers:
            months = [0] * 12
            for cid in s.pop("chs"):
                for i, v in enumerate(recap.channel_monthly(cid, y)):
                    months[i] += v
            spark["g:" + (s["gid"] or s["name"])] = months
        top_channels = sorted(
            ({"ch": c["id"], "name": c["name"], "server": c["server"], "gid": c.get("gid", ""),
              "msgs": sum(recap.channel_monthly(c["id"], y))}
             for c in channels if c.get("type") == "SERVER"),
            key=lambda c: (-c["msgs"], c["name"]))
        top_channels = [c for c in top_channels if c["msgs"]][:5]
        for item in people + groups + top_channels:
            spark[item["ch"]] = recap.channel_monthly(item["ch"], y)

        hangout = None
        if act.get("by_channel"):
            cid, v = max(act["by_channel"].items(), key=lambda kv: (kv[1]["ms"], kv[0]))
            hangout = {"cid": cid, "gid": v["gid"], "server": servers_idx.get(v["gid"], ""),
                       "name": ch_names.get(cid, ""), "ms": v["ms"], "n": v["n"]}

        voice = None
        if act.get("sessions"):
            lg = act.get("longest") or {}
            where = ""
            if lg.get("dm"):
                ch = by_id.get(lg.get("channel_id"))
                if ch and not _is_blocked(ch, blocked, self_id):
                    where = (user_map.get(ch.get("peer") or "")
                             or _DISCRIM_RE.sub("", ch["name"]).strip())
            elif lg.get("guild_id"):
                where = servers_idx.get(lg["guild_id"], "")
            dm_ms = sum(v["ms"] for v in act.get("dm_calls", {}).values())
            voice = {"ms": act["voice_ms"], "sessions": act["sessions"],
                     "speaking_ms": act.get("speaking_ms", 0),
                     "listening_ms": act.get("listening_ms", 0),
                     "stream_ms": act.get("stream_ms", 0), "streams": act.get("streams", 0),
                     "dm_ms": dm_ms, "server_ms": act["voice_ms"] - dm_ms,
                     "monthly_ms": act.get("monthly_voice_ms", [0] * 12),
                     "longest": {"ms": lg.get("ms", 0), "ts": lg.get("ts", ""),
                                 "where": where, "dm": bool(lg.get("dm"))}}

        prev = None
        py = str(int(y) - 1)
        if py in recap.years:
            p_start, _ = _year_span(py, data_start, data_end)
            if p_start <= f"{py}-{start[5:]}":
                same = [n for d, n in day_counts.items()
                        if d[:4] == py and start[5:] <= d[5:] <= end[5:]]
                n_prev = sum(same)
                if n_prev >= 30:
                    voice_days = (act_years.get(py) or {}).get("daily_voice_ms", {})
                    same_voice = [ms for day, ms in voice_days.items() if start[5:] <= day[5:] <= end[5:]]
                    prev = {"year": py, "msgs": n_prev, "active_days": sum(1 for n in same if n > 0),
                            "voice_ms": sum(same_voice) if same_voice else None}

        played = []
        for g in games or ():
            last = (g.get("last_played") or "")[:4]
            first = (g.get("first_played") or "")[:4] or last
            if first and last and first <= y <= last:
                played.append(g)
        played.sort(key=lambda g: (-g.get("hours", 0), g.get("name", "")))

        mentions = [[uid, user_map.get(uid, ""), n] for uid, n in yr["mentions"].most_common(5)
                    if uid != str(self_id)][:3]
        data[y] = {
            "year": y, "range": [start, end], "partial": end < f"{y}-12-31",
            "msgs": yr["msgs"], "text_msgs": yr["text_msgs"], "words": yr["words"],
            "chars": yr["chars"], "attachments": yr["attachments"],
            "active_days": peaks["active_days"], "busiest": peaks["busiest"],
            "streak": peaks["streak"], "hours": yr["hours"], "weekdays": yr["weekdays"],
            "monthly": yr["monthly"],
            "emoji": yr["emoji"].most_common(10), "words_top": yr["word_freq"].most_common(30),
            "laughs": yr["laughs"], "questions": yr["questions"], "caps": yr["caps"],
            "links": yr["links"], "domains": yr["domains"].most_common(5),
            "mentions": mentions, "longest": yr["longest"], "first": yr["first"],
            "people": people, "groups": groups, "top_servers": top_servers,
            "top_channels": top_channels, "hangout": hangout, "voice": voice,
            "events": act.get("events", {}), "prev": prev, "games": played[:5],
            "spark": spark,
        }
    return {"years": years, "data": data}


# ─── GAME NAMES (network, optional) ───────────────────────────────────

_UA = "DiscordArchiveViewer/1.0 (+local data package viewer)"


def _http_get(url, timeout=6):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def resolve_games(app_ids, fetch=None, workers=4, total_timeout=15.0):
    """Look up game names and icons for application ids.

    Uses Discord's public endpoint /applications/{id}/rpc (only the ids are
    sent) and inlines icons as data URIs so the viewer needs no network later.
    Never raises; ids that fail or time out are simply missing from the result.
    """
    import base64
    import time as _t
    from concurrent.futures import ThreadPoolExecutor, as_completed

    ids = [str(a) for a in dict.fromkeys(app_ids) if a]
    if not ids:
        return {}
    fetch = fetch or _http_get

    def one(app_id):
        info = json.loads(fetch(f"https://discord.com/api/v10/applications/{app_id}/rpc"))
        name = (info.get("name") or "").strip()
        icon = ""
        if info.get("icon"):
            try:
                raw = fetch(f"https://cdn.discordapp.com/app-icons/{app_id}/{info['icon']}.png?size=64")
                icon = "data:image/png;base64," + base64.b64encode(raw).decode()
            except Exception:
                icon = ""
        return app_id, {"name": name, "icon": icon}

    out = {}
    deadline = _t.monotonic() + total_timeout
    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        futs = [ex.submit(one, a) for a in ids]
        for fut in as_completed(futs, timeout=max(0.1, deadline - _t.monotonic())):
            try:
                app_id, info = fut.result(timeout=0)
            except Exception:
                continue
            if info["name"]:
                out[app_id] = info
    except Exception:
        pass                       # overall timeout: keep what we have
    finally:
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            ex.shutdown(wait=False)
    return out


# ─── IMAGES FOR THE SHARE CARDS ─────────────────────────────────────────

_EMOJI_TAG_RE = re.compile(r"^<(a?):\w+:(\d+)>$")


def recap_image_urls(checkpoint, people, server_icons, home_emoji=(), per_year=8):
    """The remote images the Checkpoint shows: {"avatar": {user id: url},
    "server": {guild id: url}, "emoji": {emoji id: url}}. Images that are
    already data URIs are left out."""
    avatars, servers, emoji = {}, {}, {}

    def add_emoji(e):
        m = _EMOJI_TAG_RE.match(e or "")
        if m:
            ext = "gif" if m.group(1) else "png"
            emoji.setdefault(m.group(2), f"https://cdn.discordapp.com/emojis/{m.group(2)}.{ext}?size=96")

    for y in (checkpoint or {}).get("data", {}).values():
        for p in (y.get("people") or [])[:4]:
            url = ((people or {}).get(p.get("id")) or {}).get("avatar") or ""
            if url.startswith("http"):
                avatars[p["id"]] = url
        for s in (y.get("top_servers") or [])[:5]:
            url = (server_icons or {}).get(s.get("gid") or "") or ""
            if url.startswith("http"):
                servers[s["gid"]] = url
        for e, _n in (y.get("emoji") or [])[:per_year]:
            add_emoji(e)
    for e, _n in list(home_emoji or [])[:24]:
        add_emoji(e)
    return {"avatar": avatars, "server": servers, "emoji": emoji}


def _image_mime(raw):
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    if raw[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    return ""


def inline_images(urls, fetch=None, workers=8, total_timeout=15.0, max_bytes=300_000):
    """Download images and return {url: data URI}.

    The share cards are drawn on a canvas, and a canvas that has drawn a
    cross-origin image can no longer be exported, so avatars, server icons and
    custom emoji are inlined; they then also show offline. Never raises:
    failures, time-outs, non-images and files over max_bytes are left out.
    """
    import base64
    import time as _t
    from concurrent.futures import ThreadPoolExecutor, as_completed

    urls = [u for u in dict.fromkeys(urls) if u and str(u).startswith("https://")]
    if not urls:
        return {}
    fetch = fetch or _http_get

    def one(url):
        raw = fetch(url)
        mime = _image_mime(raw)
        if not mime or len(raw) > max_bytes:
            return url, ""
        return url, f"data:{mime};base64," + base64.b64encode(raw).decode()

    out = {}
    deadline = _t.monotonic() + total_timeout
    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        futs = [ex.submit(one, u) for u in urls]
        for fut in as_completed(futs, timeout=max(0.1, deadline - _t.monotonic())):
            try:
                url, data = fut.result(timeout=0)
            except Exception:
                continue
            if data:
                out[url] = data
    except Exception:
        pass                       # overall timeout: keep what we have
    finally:
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            ex.shutdown(wait=False)
    return out

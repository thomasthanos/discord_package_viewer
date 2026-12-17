"""
Discord Data Package Viewer — v4

Usage:
  GUI mode:  python generate_discord_viewer.py        (opens file-picker window)
  CLI mode:  python generate_discord_viewer.py <path> [out.html] [--offline]
             (headless; --offline skips Tenor thumbnails and game-name lookups)

Δημιουργεί: discord_viewer.html  (standalone, ανοίγει στον browser)
"""

import json, sys, base64, hashlib, re, logging
from pathlib import Path
from datetime import datetime
from collections import defaultdict, Counter

import checkpoint_data as cd
import checkpoint_ui as cpui

log = logging.getLogger("discord_viewer")


def configure_logging():
    """Warnings go to stderr. The windowed .exe has no stderr (sys.stderr is
    None), where a stream handler fails on every record ("--- Logging error ---"
    in the log), so it gets a NullHandler and the GUI adds its own handler."""
    root = logging.getLogger()
    if root.handlers:
        return
    if sys.stderr is None:
        root.addHandler(logging.NullHandler())
        root.setLevel(logging.WARNING)
    else:
        logging.basicConfig(level=logging.WARNING, format="[%(levelname)s] %(message)s")


configure_logging()

# Fix Windows console encoding for Greek text
try:
    if sys.stdout and sys.stdout.encoding and sys.stdout.encoding.lower() not in ('utf-8', 'utf8'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    if sys.stderr and sys.stderr.encoding and sys.stderr.encoding.lower() not in ('utf-8', 'utf8'):
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

__version__ = "4.0.2"

PACKAGE_PATH = None   # Set dynamically by CLI arg or GUI selection
OUTPUT_FILE  = None   # Derived: package_parent / "discord_viewer.html"

# ─── HELPERS ──────────────────────────────────────────────
def b64_file(path):
    if not path or not path.exists(): return None
    ext  = path.suffix.lower().lstrip(".")
    mime = {"gif":"image/gif","png":"image/png","jpg":"image/jpeg","jpeg":"image/jpeg","webp":"image/webp"}.get(ext,"application/octet-stream")
    return f"data:{mime};base64,{base64.b64encode(path.read_bytes()).decode()}"

def _resource_path(*parts):
    """Path to a file shipped with the tool (works from source and from the
    PyInstaller one-file exe, which unpacks into sys._MEIPASS)."""
    base = getattr(sys, "_MEIPASS", None) or Path(__file__).resolve().parent
    return Path(base).joinpath(*parts)


def _vendor_script_tag(name, cdn_url):
    """Inline a bundled JS library so the viewer works offline; fall back to
    the CDN (with a warning) if the file is missing."""
    p = _resource_path("vendor", name)
    try:
        src = p.read_text(encoding="utf-8").replace("</script", "<\\/script")
        return f"<script>{src}</script>"
    except OSError:
        log.warning("%s not found next to the script — charts will need internet (%s)",
                    name, cdn_url)
        return f'<script src="{cdn_url}"></script>'


GOOGLE_FONTS_URL = (
    "https://fonts.googleapis.com/css2?family=Sofia+Sans:wght@400..800"
    "&family=Sofia+Sans+Extra+Condensed:ital,wght@0,500..900;1,500..900"
    "&family=Noto+Serif+Display:ital,wght@1,500..800&family=JetBrains+Mono:wght@400..700&display=swap")


def _fonts_tag():
    """Inline the bundled fonts (vendor/fonts) so the viewer looks the same
    offline and makes no request to Google; fall back to Google Fonts."""
    css_path = _resource_path("vendor", "fonts", "fonts.css")
    try:
        css = css_path.read_text(encoding="utf-8")
        files = {}
        for name in set(re.findall(r"url\(([\w.-]+\.woff2)\)", css)):
            files[name] = base64.b64encode((css_path.parent / name).read_bytes()).decode()
    except OSError as e:
        log.warning("Bundled fonts missing (%s) — the viewer will load them from Google Fonts", e)
        return ('<link rel="preconnect" href="https://fonts.googleapis.com">\n'
                f'<link href="{GOOGLE_FONTS_URL}" rel="stylesheet">')
    css = re.sub(r"/\*.*?\*/\s*", "", css, flags=re.S)
    css = re.sub(r"url\(([\w.-]+\.woff2)\)", lambda m: f"url(data:font/woff2;base64,{files[m.group(1)]})", css)
    return f"<style>{css}</style>"


# Embed browser-icon.ico as base64 favicon
def _load_ico():
    for name in ("browser-icon.ico", "icon.ico"):
        ico = _resource_path(name)
        if ico.exists():
            return f"data:image/x-icon;base64,{base64.b64encode(ico.read_bytes()).decode()}"
    return ""
ICO_B64 = _load_ico()

def name_to_color(name):
    """Generate a consistent HSL color from a name string."""
    h = int(hashlib.md5(name.encode()).hexdigest()[:4], 16) % 360
    return h

# ─── GUI STDOUT / LOG HELPERS ────────────────────────────

# Status keywords: map print output → friendly status string
_STATUS_PATTERNS = [
    # Most specific first: the first keyword found in a line wins.
    ("Activity: scanning", "Reading activity (voice, calls)…"),
    ("Activity summary",   "Activity loaded"),
    ("Checkpoint:",        "Building Checkpoint…"),
    ("Game names",         "Looking up game names…"),
    ("Milestones",         "Finding milestones…"),
    ("Time zone",          "Converting to local time…"),
    ("Extracting",       "Extracting ZIP…"),
    ("Extraction complete", "Extraction complete"),
    ("Φορτώνω",          "Loading messages…"),
    ("Fetching",         "Fetching Tenor thumbnails…"),
    ("Δημιουργώ HTML",   "Generating HTML…"),
    ("DONE!",            "Complete!"),
    ("User:",            "Loaded user profile"),
    ("Servers:",         "Loaded servers"),
    ("Activity events:", "Loaded activity"),
    ("Quests:",          "Loading extras…"),
    ("User map:",        "Resolving @mentions…"),
]


import re as _re
_PCT_RE = _re.compile(r'(\d+)/(\d+)\s+files\s+\((\d+)%\)')

class TextRedirector:
    """Intercepts stdout/stderr writes → Text widget + optional status label."""
    def __init__(self, text_widget, original, tag="stdout", status_var=None, progress_ref=None):
        self.text_widget = text_widget
        self.original = original
        self.tag = tag
        self.status_var = status_var
        self.progress_ref = progress_ref   # (CTkProgressBar, tk_root) or None
        self.encoding = "utf-8"
        self.errors = "replace"

    def write(self, s):
        if self.original:
            try: self.original.write(s)
            except Exception: pass
        if self.text_widget and s:
            self.text_widget.after(0, self._append, s)

    def _append(self, s):
        try:
            self.text_widget.configure(state="normal")
            self.text_widget.insert("end", s, (self.tag,))
            self.text_widget.see("end")
            self.text_widget.configure(state="disabled")
        except Exception:
            pass
        # Update status label from key phrases
        if self.status_var and s.strip():
            for keyword, status in _STATUS_PATTERNS:
                if keyword in s:
                    try: self.status_var.set(status)
                    except Exception: pass
                    break
        # Update progress bar with extraction percentage
        if self.progress_ref and s.strip():
            m = _PCT_RE.search(s)
            if m:
                done, total, pct = int(m.group(1)), int(m.group(2)), int(m.group(3))
                bar, root = self.progress_ref
                try:
                    bar.configure(mode="determinate")
                    bar.set(pct / 100)
                    if self.status_var:
                        self.status_var.set(f"Extracting…  {done:,} / {total:,}  ({pct}%)")
                except Exception:
                    pass

    def flush(self):
        if self.original:
            try: self.original.flush()
            except Exception: pass

    def reconfigure(self, **kwargs):
        pass  # no-op: prevents crash from module-level encoding fix


class TextWidgetLogHandler(logging.Handler):
    """Routes logging.warning() etc. into the GUI text widget."""
    def __init__(self, text_widget):
        super().__init__()
        self.text_widget = text_widget

    def emit(self, record):
        msg = self.format(record) + "\n"
        if self.text_widget:
            self.text_widget.after(0, self._append, msg)

    def _append(self, msg):
        try:
            self.text_widget.configure(state="normal")
            self.text_widget.insert("end", msg, ("warning",))
            self.text_widget.see("end")
            self.text_widget.configure(state="disabled")
        except Exception:
            pass

# ─── LOAD DATA ────────────────────────────────────────────
def load_user():
    p = PACKAGE_PATH / "Account" / "user.json"
    with open(p, encoding="utf-8") as f:
        d = json.load(f)
    # Decode account creation date from Discord snowflake ID
    uid = d.get("id", "0")
    try:
        from datetime import timezone
        created_ms = (int(uid) >> 22) + 1420070400000
        created_iso = datetime.fromtimestamp(created_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        created_iso = ""
    
    # Parse flags for badges (flags are strings in newer exports)
    flags_raw = d.get("flags", [])
    badge_names = []
    flag_map_str = {
        "STAFF":                    "Staff",
        "PARTNER":                  "Partner",
        "HYPESQUAD":                "HypeSquad Events",
        "HYPESQUAD_ONLINE_HOUSE_1": "HypeSquad Bravery",
        "HYPESQUAD_ONLINE_HOUSE_2": "HypeSquad Brilliance",
        "HYPESQUAD_ONLINE_HOUSE_3": "HypeSquad Balance",
        "BUG_HUNTER_LEVEL_1":       "Bug Hunter Level 1",
        "BUG_HUNTER_LEVEL_2":       "Bug Hunter Level 2",
        "PREMIUM_EARLY_SUPPORTER":  "Early Supporter",
        "VERIFIED_DEVELOPER":       "Verified Bot Developer",
        "ACTIVE_DEVELOPER":         "Active Developer",
        "PREMIUM_DISCRIMINATOR":    "Premium Discriminator",
        "USED_DESKTOP_CLIENT":      "Desktop User",
        "USED_WEB_CLIENT":          "Web User",
        "USED_MOBILE_CLIENT":       "Mobile User",
        "CERTIFIED_MODERATOR":      "Certified Moderator",
        "SPAMMER":                  "Spammer",
        "BOT_HTTP_INTERACTIONS":    "HTTP Interaction Bot",
        "QUARANTINED":              "Quarantined",
    }
    # Bitmask → badge for integer flag decoding
    flag_map_int = {
        1:       "Staff",
        2:       "Partner",
        4:       "HypeSquad Events",
        8:       "Bug Hunter Level 1",
        64:      "HypeSquad Bravery",
        128:     "HypeSquad Brilliance",
        256:     "HypeSquad Balance",
        512:     "Early Supporter",
        16384:   "Bug Hunter Level 2",
        65536:   "Verified Bot",
        131072:  "Verified Bot Developer",
        262144:  "Certified Moderator",
        4194304: "Active Developer",
    }
    # Normalise flags_raw into a list regardless of input type
    if isinstance(flags_raw, dict):
        # Some exports use {"public_flags": 123, ...} — extract values
        flags = []
        for v in flags_raw.values():
            if isinstance(v, int):
                flags.append(v)
            elif isinstance(v, str):
                flags.append(v)
    elif isinstance(flags_raw, (str, int)):
        flags = [flags_raw]
    elif isinstance(flags_raw, list):
        flags = flags_raw
    else:
        flags = []
    for flag in flags:
        if isinstance(flag, str) and flag in flag_map_str:
            badge_names.append(flag_map_str[flag])
        elif isinstance(flag, str):
            log.debug("Unknown string flag: %s", flag)
        elif isinstance(flag, int):
            # Decode bitmask: test each known bit
            decoded = False
            for bit, name in flag_map_int.items():
                if flag & bit:
                    badge_names.append(name)
                    decoded = True
            if not decoded and flag != 0:
                log.debug("Unknown integer flag value: %d", flag)
    
    return {
        "id":            uid,
        "username":      d.get("username","unknown"),
        "global_name":   d.get("global_name") or d.get("username",""),
        "email":         d.get("email",""),
        "avatar_hash":   d.get("avatar_hash",""),
        "has_mobile":    bool(d.get("has_mobile")),
        "has_phone":     bool(d.get("phone")),
        "premium_until": d.get("premium_until",""),
        "phone":         d.get("phone",""),
        "flags":         flags,
        "badges":        badge_names,
        "created_at":    created_iso,
    }

def load_servers():
    p = PACKAGE_PATH / "Servers" / "index.json"
    if not p.exists(): return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f)

def load_connections(user_data):
    """Extract linked accounts (Spotify, PSN, Epic etc.) from user.json"""
    conn_icons = {
        "spotify":     "🎵", "epicgames":  "🎮", "playstation": "🎮",
        "xbox":        "🎮", "steam":      "🎮", "twitch":      "📺",
        "youtube":     "📺", "twitter":    "🐦", "reddit":      "👾",
        "github":      "💻", "instagram":  "📸", "tiktok":      "🎵",
        "leagueoflegends": "🎮", "battlenet": "🎮", "contacts":  "📱",
    }
    out = []
    for c in user_data.get("connections", []):
        if c.get("revoked"): continue
        ctype = c.get("type","")
        out.append({
            "type":     ctype,
            "name":     c.get("name",""),
            "verified": c.get("verified", False),
            "icon":     conn_icons.get(ctype, "🔗"),
        })
    return out

def load_top_games(user_data):
    """Extract top games by playtime from user_activity_application_statistics"""
    games = []
    for g in user_data.get("user_activity_application_statistics", []):
        dur = g.get("total_duration", 0)
        if dur < 60: continue  # skip < 1 min
        games.append({
            "app_id":     str(g["application_id"]),
            "hours":      round(dur / 3600, 1),
            "last_played": (g.get("last_played_at") or "")[:10],
            "first_played": (g.get("first_played_at") or "")[:10],
            "name":       "",
            "icon":       "",
        })
    games.sort(key=lambda x: x["hours"], reverse=True)
    return games[:15]

def load_friends(user_data):
    """Extract friends list from relationships"""
    friends, blocked = [], []
    for r in user_data.get("relationships", []):
        u = r.get("user", {})
        name = u.get("global_name") or u.get("username","?")
        entry = {"name": name, "username": u.get("username",""), "type": r.get("type",""),
                 "id": str(u.get("id") or r.get("id") or "")}
        if r.get("type") in ("FRIEND", 1, "1"):
            friends.append(entry)
        elif r.get("type") in ("BLOCKED", 2, "2"):
            blocked.append(entry)
    return {"friends": friends, "blocked_count": len(blocked)}

def load_notes(user_data):
    """Extract notes written about other users"""
    return [{"uid": uid, "text": text}
            for uid, text in user_data.get("notes", {}).items()
            if text and text.strip()]

def mask_ip(ip):
    """Keep only the network part of an IP so the HTML never holds the full
    address: IPv4 → first two octets, IPv6 → first 32 bits (IPv4-mapped IPv6
    is masked as IPv4). Anything unparseable becomes a placeholder."""
    import ipaddress
    raw = (ip or "").strip()
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return "…"
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        a, b = str(addr).split(".")[:2]
        return f"{a}.{b}.x.x"
    net = ipaddress.ip_network(f"{addr}/32", strict=False)
    return f"{net.network_address}/32".replace("::/32", "::…")


def load_sessions(user_data):
    """Extract login sessions"""
    out = []
    for s in user_data.get("user_sessions", []):
        ud = s.get("user_data", {})
        ci = ud.get("client_info", {})
        out.append({
            "created":  (ud.get("creation_time") or "")[:10],
            "last_used":(ud.get("approx_last_used_time") or "")[:10],
            "os":       ci.get("os","?"),
            "platform": ci.get("platform","?"),
            "ip":       mask_ip(ci.get("ip","")),
            "mfa":      ud.get("is_mfa", False),
        })
    out.sort(key=lambda x: x["created"], reverse=True)
    return out

def load_quests(pkg_path):
    """Load quest completion data"""
    p = pkg_path / "Ads" / "quests_user_status.json"
    if not p.exists(): return []
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    out = []
    for q in data:
        out.append({
            "quest_id":    q.get("quest_id",""),
            "enrolled":    (q.get("enrolled_at") or "")[:10],
            "completed":   (q.get("completed_at") or "")[:10],
            "claimed":     (q.get("claimed_at") or "")[:10],
            "done":        bool(q.get("completed_at")),
        })
    out.sort(key=lambda x: x["enrolled"], reverse=True)
    return out

def load_poker(pkg_path):
    """Load poker stats"""
    act_dir = pkg_path / "Activities"
    data = None
    if act_dir.exists():
        for sub in sorted(act_dir.iterdir()):
            if not sub.is_dir(): continue
            p = sub / "poker" / "poker.json"
            if p.exists():
                try:
                    with open(p, encoding="utf-8") as f:
                        data = json.load(f)
                    break
                except Exception as exc:
                    print(f"    [warn] poker parse error in {sub.name}: {exc}")
    if not data: return {}
    gs = data.get("global_stats", {})
    return {
        "games_played":    gs.get("games_played", 0),
        "games_won":       gs.get("games_won", 0),
        "pvp_games":       gs.get("pvp_games_played", 0),
        "bot_games":       gs.get("bot_games_played", 0),
        "biggest_pot":     gs.get("biggest_pot", 0),
        "most_chips":      gs.get("most_chips", 0),
        "chip_reserve":    gs.get("chip_reserve", 0),
        "all_ins":         gs.get("all_ins", 0),
        "folds":           gs.get("folds", 0),
        "play_time_min":   round(gs.get("play_time", 0) / 60, 1),
        "emoted":          gs.get("emoted", 0),
    }

def load_nitro_history(pkg_path):
    """Load Nitro subscription history from entitlements"""
    p = pkg_path / "Account" / "user_data_exports" / "discord_billing" / "entitlements.json"
    if not p.exists(): return []
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    
    NITRO_SKUS = {
        "521847234246082599": "Nitro",
        "521846918637420545": "Nitro Classic",
        "628379670982688768": "Nitro Basic",
        "743225458687041556": "Nitro Basic",
        "1086939278932725811": "Nitro",
        "1096263500899344394": "Nitro Basic",
        "590663762298667008": "Server Boost",
        "521847876940505088": "Server Boost",
    }
    PLAN_NAMES = {
        "511651880837840896": "Monthly",
        "642251038925127690": "Monthly",
        "978380684370378762": "Monthly",
        "511651885459963904": "Yearly",
        "641446808627216404": "Yearly",
        "521846935048470528": "Yearly (Classic)",
    }
    
    entries = []
    for r in data.get("records", []):
        sku = str(r.get("sku_id",""))
        if sku not in NITRO_SKUS: continue
        started  = (r.get("starts_at") or r.get("created_at") or "")[:10]
        ended    = (r.get("ends_at") or r.get("deleted_at") or "")[:10]
        plan     = PLAN_NAMES.get(str(r.get("subscription_plan_id","")), "")
        gifter   = r.get("gifter_user_id")
        entries.append({
            "tier":    NITRO_SKUS[sku],
            "plan":    plan,
            "started": started,
            "ended":   ended,
            "gifted":  bool(gifter),
            "gifter":  gifter or "",
        })
    # deduplicate by started date
    seen = set()
    unique = []
    for e in sorted(entries, key=lambda x: x["started"]):
        key = e["started"]
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return unique

def load_payments_summary(pkg_path):
    """Load payment history"""
    p = pkg_path / "Account" / "user_data_exports" / "discord_billing" / "payments.json"
    if not p.exists(): return {"total_real": 0, "total_orbs": 0, "items": []}
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    
    total_real, total_orbs = 0, 0
    items = []
    for r in data.get("records", []):
        curr   = r.get("currency","")
        amt    = r.get("amount", 0)
        desc   = r.get("description","")
        date   = r.get("created_at","")[:10]
        status = r.get("status", 0)
        if status != 1: continue  # only succeeded
        if curr == "discord_orb":
            total_orbs += amt
        else:
            total_real += amt
        items.append({"desc": desc, "date": date, "currency": curr,
                      "amount": amt, "orbs": curr=="discord_orb"})
    items.sort(key=lambda x: x["date"], reverse=True)
    return {"total_real": total_real, "total_orbs": total_orbs, "items": items}


import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

def fetch_tenor_thumb(tenor_id):
    """Fetch Tenor thumbnail URL with retry + exponential backoff on 429 rate-limits.

    Strategy:
      - Up to 4 attempts per ID
      - On HTTP 429: wait 1s * 2^attempt + small random jitter before retry
      - On other errors: retry once immediately, then give up
    """
    import time as _t, random as _r
    url = f"https://tenor.com/oembed?url=https://tenor.com/view/{tenor_id}&format=json"
    # Slightly randomised UA to reduce fingerprinting
    ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
          "AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/124.0.0.0 Safari/537.36")
    # Returns the thumbnail URL, "" when unknown (network trouble), or None
    # when Tenor says the GIF no longer exists.
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ua})
            with urllib.request.urlopen(req, timeout=4) as r:
                d = json.loads(r.read())
                return d.get("thumbnail_url") or d.get("url") or ""
        except urllib.error.HTTPError as e:
            if e.code == 429:
                # Rate-limited: exponential backoff with jitter
                wait = (2 ** attempt) + _r.uniform(0.1, 0.8)
                _t.sleep(wait)
                continue
            log.debug("Tenor HTTP %d for %s", e.code, tenor_id)
            # 404/410 → the GIF was deleted: remember it so the viewer can show
            # a "no longer available" card instead of Tenor's 404 page.
            return None if e.code in (404, 410) else ""
        except Exception as e:
            if attempt < 1:
                _t.sleep(0.2 + _r.uniform(0, 0.2))
                continue
            log.debug("Tenor fetch failed for %s: %s", tenor_id, e)
            return ""
    return ""

_TENOR_THUMB_CACHE = {}

def get_tenor_thumb(tenor_id):
    if tenor_id not in _TENOR_THUMB_CACHE:
        _TENOR_THUMB_CACHE[tenor_id] = fetch_tenor_thumb(tenor_id)
    return _TENOR_THUMB_CACHE[tenor_id]

# ─── CHANNEL METADATA (Messages/c<id>/channel.json) ─────────
_GUILD_CH_TYPES = {"GUILD_TEXT", "GUILD_VOICE", "GUILD_CATEGORY", "GUILD_NEWS",
                   "GUILD_ANNOUNCEMENT", "GUILD_STORE", "GUILD_STAGE_VOICE", "GUILD_FORUM",
                   "GUILD_MEDIA", "GUILD_DIRECTORY", "PUBLIC_THREAD", "PRIVATE_THREAD",
                   "ANNOUNCEMENT_THREAD", "NEWS_THREAD"}


def _channel_kind(ch_type):
    """Map channel.json 'type' (int or string, depending on export age) to
    'dm' | 'group' | 'guild' | ''."""
    if isinstance(ch_type, int):
        return {1: "dm", 3: "group"}.get(ch_type, "guild")
    t = str(ch_type or "").upper()
    if t.isdigit():
        return _channel_kind(int(t))
    if t == "DM":
        return "dm"
    if t in ("GROUP_DM", "GROUP"):
        return "group"
    if t in _GUILD_CH_TYPES or t.startswith("GUILD"):
        return "guild"
    return ""


def _read_channel_meta(ch_dir):
    """Read channel.json defensively. Returns {} when absent or unreadable."""
    p = ch_dir / "channel.json"
    if not p.exists():
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError) as e:
        log.warning("Could not read %s: %s", p, e)
        return {}
    if not isinstance(d, dict):
        return {}
    recips = []
    for r in d.get("recipients") or []:
        rid = r.get("id") if isinstance(r, dict) else r
        if rid:
            recips.append(str(rid))
    guild = d.get("guild") if isinstance(d.get("guild"), dict) else {}
    return {
        "kind":       _channel_kind(d.get("type")),
        "name":       (d.get("name") or "").strip(),
        "recipients": recips,
        "gid":        str(guild.get("id") or d.get("guild_id") or ""),
        "gname":      (guild.get("name") or "").strip(),
    }


def describe_channel(ch_label, meta, user_map=None, self_id=""):
    """Work out how a channel should be shown: name, server, type and ids.
    Prefers channel.json; falls back to parsing the index.json label."""
    user_map = user_map or {}
    label = ch_label or ""
    kind = meta.get("kind") or ""
    if not kind:
        if "Direct Message" in label:
            kind = "dm"
        elif " in " in label:
            kind = "guild"
    others = [r for r in meta.get("recipients", []) if r != str(self_id)]
    out = {"name": label, "server": "", "type": "SERVER", "kind": kind or "unknown",
           "gid": meta.get("gid", ""), "group": False, "peer": "", "members": []}
    if kind == "dm":
        peer = others[0] if others else ""
        name = label.replace("Direct Message with ", "").strip() if "Direct Message" in label else ""
        out.update(type="DM", server="DM", peer=peer,
                   name=name or user_map.get(peer) or meta.get("name") or label or "DM")
    elif kind == "group":
        names = [user_map.get(r) for r in others if user_map.get(r)]
        out.update(type="DM", server="DM", group=True, members=others,
                   name=meta.get("name") or ", ".join(names[:4]) or label or "Group DM")
    elif kind == "guild":
        gname = meta.get("gname", "")
        name, server = meta.get("name", ""), gname
        if gname and label.endswith(" in " + gname):
            name = name or label[: -len(" in " + gname)].strip()
        elif " in " in label and not (name and server):
            lname, lserver = (x.strip() for x in label.split(" in ", 1))
            name, server = name or lname, server or lserver
        out.update(name=name or label, server=server)
    return out


def load_messages(channel_index, *, localize=None, user_map=None, self_id="", recap=None):
    msgs_dir = PACKAGE_PATH / "Messages"
    localize = localize or cd.Localizer()
    channels, all_msgs, total = [], {}, 0
    dirs = sorted([d for d in msgs_dir.iterdir() if d.is_dir()])
    print(f"  Φορτώνω {len(dirs)} φακέλους...")

    # ── Single-pass stats accumulators (avoids re-iterating all messages) ──
    st_monthly   = defaultdict(int)
    st_daily     = defaultdict(int)
    st_hourly    = defaultdict(int)
    st_word_freq = Counter()
    st_emoji_freq = Counter()
    st_total_words = 0
    st_att_images = 0
    st_att_videos = 0
    st_att_files  = 0
    st_att_ext    = Counter()
    st_first_ts   = None
    st_last_ts    = None

    for i, ch_dir in enumerate(dirs):
        ch_id    = ch_dir.name.lstrip("c")
        ch_label = channel_index.get(ch_id) or ""
        info     = describe_channel(ch_label, _read_channel_meta(ch_dir), user_map, self_id)

        msgs_path = ch_dir / "messages.json"
        if not msgs_path.exists(): continue
        try:
            with open(msgs_path, encoding="utf-8") as f:
                raw = json.load(f)
        except (json.JSONDecodeError, ValueError) as e:
            log.warning("Corrupted messages.json in %s: %s — channel skipped", ch_dir.name, e)
            continue
        except OSError as e:
            log.warning("Could not read %s: %s", msgs_path, e)
            continue

        messages = []
        for m in raw:
            # Support both old (Contents/Attachments) and new (content/attachments) key casing
            c = (m.get("content") or m.get("Contents") or "").strip()
            # Attachments: newer exports → list of dicts; older → space-separated string
            att_raw = m.get("attachments") if "attachments" in m else m.get("Attachments") or ""
            if isinstance(att_raw, list):
                urls = []
                for att in att_raw:
                    if isinstance(att, dict):
                        u = att.get("url") or att.get("proxy_url") or ""
                    else:
                        u = str(att)
                    if u: urls.append(u)
                a = " ".join(urls)
            else:
                a = str(att_raw).strip() if att_raw else ""
            # Timestamps are UTC in the package → convert to the local clock once,
            # so the chat, charts, filters and recap all agree.
            ts      = localize(m.get("Timestamp") or m.get("timestamp") or "")
            msg_id  = str(m.get("ID") or m.get("id") or "")
            # Author (present in newer package exports)
            author_obj  = m.get("author") or {}
            author_name = (author_obj.get("global_name") or author_obj.get("username") or "").strip()
            author_id   = str(author_obj.get("id") or "")
            if not c and not a: continue
            messages.append({
                "id": msg_id, "ts": ts, "c": c, "a": a,
                "author": author_name, "author_id": author_id,
            })

            # ── Accumulate stats inline (single pass) ──
            if ts:
                try:
                    st_monthly[ts[:7]] += 1
                    st_daily[ts[:10]] += 1
                    st_hourly[int(ts[11:13])] += 1
                except (ValueError, IndexError):
                    pass
                if st_first_ts is None or ts < st_first_ts: st_first_ts = ts
                if st_last_ts  is None or ts > st_last_ts:  st_last_ts  = ts
            em = toks = None
            wc = 0
            if c:
                em, toks, wc = cd.find_emoji(c), cd.tokenize(c), cd.word_count(c)
                st_emoji_freq.update(em)
                st_word_freq.update(toks)
                st_total_words += wc
            if a:
                for url in a.split():
                    ext = url.split("?")[0].rsplit(".", 1)[-1].lower() if "." in url else ""
                    st_att_ext[ext] += 1
                    if ext in _IMG_EXT:
                        st_att_images += 1
                    elif ext in _VID_EXT:
                        st_att_videos += 1
                    else:
                        st_att_files += 1
            if recap is not None and ts:
                recap.add(ts, c, a, ch_id, msg_id, tokens=toks, emoji=em, words=wc)

        if not messages: continue
        # Oldest first (the chat renders the array tail at the bottom). Snowflake
        # ids grow with time, so they give a stable order even for equal seconds.
        messages.sort(key=lambda x: (x["ts"], int(x["id"]) if x["id"].isdigit() else 0))
        total += len(messages)

        channels.append({
            "id":       ch_id,
            "name":     info["name"],
            "server":   info["server"],
            "type":     info["type"],
            "kind":     info["kind"],
            "gid":      info["gid"],
            "group":    info["group"],
            "peer":     info["peer"],
            "members":  info["members"],
            "count":    len(messages),
            "first_ts": messages[0]["ts"],
            "last_ts":  messages[-1]["ts"],
            # NOTE: messages NOT stored here — returned separately in all_msgs
            # to avoid holding two in-memory copies during HTML generation.
        })
        all_msgs[ch_id] = messages
        if (i+1) % 100 == 0:
            print(f"  ... {i+1}/{len(dirs)}")

    # DEFAULT SORT: by message count descending
    channels.sort(key=lambda x: x["count"], reverse=True)
    # keep all_msgs in the same sorted order for consistency
    all_msgs = {ch["id"]: all_msgs[ch["id"]] for ch in channels}
    print(f"  OK: {len(channels)} κανάλια | {total:,} msgs")

    stats_accum = {
        "monthly": st_monthly, "daily": st_daily, "hourly": st_hourly,
        "word_freq": st_word_freq, "emoji_freq": st_emoji_freq,
        "total_words": st_total_words,
        "att_images": st_att_images, "att_videos": st_att_videos,
        "att_files": st_att_files, "att_ext_cnt": st_att_ext,
        "first_ts": st_first_ts, "last_ts": st_last_ts,
    }
    return channels, all_msgs, total, stats_accum

# Image / video extensions for attachment categorisation
_IMG_EXT  = {"jpg","jpeg","png","gif","webp","bmp","svg","avif","heic"}
_VID_EXT  = {"mp4","mov","webm","mkv","avi","m4v","flv","wmv"}


def prefetch_tenor_thumbs(channels, all_msgs):
    """Pre-fetch Tenor thumbnail URLs in parallel with a hard wall-clock cap.

    Uses max_workers=6 (not 20) to avoid thundering-herd rate-limits, a 3 s
    per-request timeout, and a 25 s global cap — so the script never hangs
    even if the network is flaky or Tenor is rate-limiting.
    Any IDs not resolved in time will simply have no thumbnail in the HTML
    (the placeholder div will still render; the iframe loads on hover as normal).
    """
    import time as _time
    tenor_ids = set()
    for ch in channels:
        for m in all_msgs.get(ch["id"], []):
            for txt in [m.get("c",""), m.get("a","")]:
                for url in re.findall(r'https?://tenor\.com/view/[\S]+', txt):
                    tid = url.rstrip('/').split('/')[-1].split('-')[-1]
                    if tid.isdigit() or len(tid) > 8:
                        tenor_ids.add(tid)
    if not tenor_ids:
        return
    tenor_ids = list(tenor_ids)
    print(f"  Fetching {len(tenor_ids)} Tenor thumbnails (max 120 s, 50 workers, retry on 429)...")
    done = [0]; failed = [0]
    deadline = _time.monotonic() + 120         # hard cap: never block > 120 s total
    # Use shutdown(wait=False, cancel_futures=True) so the executor does NOT block
    # when we exit early — without this the `with` block waits for all 1000+ threads
    # to finish even after the deadline, causing an apparent hang.
    ex = ThreadPoolExecutor(max_workers=50)
    try:
        # Stagger submissions in small batches to avoid an initial thundering-herd
        # burst that immediately triggers Tenor's rate-limiter.
        import time as _tsub, random as _rsub
        futures = {}
        for _i, tid in enumerate(tenor_ids):
            if _i > 0 and _i % 50 == 0:
                _tsub.sleep(0.15 + _rsub.uniform(0, 0.1))  # brief pause every 50 subs
            futures[ex.submit(fetch_tenor_thumb, tid)] = tid
        remaining = max(1, deadline - _time.monotonic())
        for fut in as_completed(futures, timeout=remaining):
            if _time.monotonic() > deadline:
                break
            tid = futures[fut]
            try:
                result = fut.result(timeout=0)
            except Exception:
                result = ""
            _TENOR_THUMB_CACHE[tid] = result
            done[0] += 1
            if not result:
                failed[0] += 1
    except Exception:
        pass  # as_completed timeout raises TimeoutError — handled below
    finally:
        # cancel_futures=True cancels pending (not yet running) futures immediately;
        # wait=False means we don't block for already-running threads to complete.
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            # cancel_futures added in Python 3.9 — fallback for older versions
            ex.shutdown(wait=False)
    timed_out = len(tenor_ids) - done[0]
    found = sum(1 for v in _TENOR_THUMB_CACHE.values() if v)
    gone = sum(1 for v in _TENOR_THUMB_CACHE.values() if v is None)
    print(f"  Tenor thumbs: {found} found, {gone} deleted, {failed[0] - gone} failed, "
          f"{timed_out} timed-out")
    if found == 0 and len(tenor_ids) > 0:
        log.warning("All %d Tenor fetches failed/timed-out — "
                    "you may be offline or rate-limited.", len(tenor_ids))
    elif failed[0] + timed_out > 0:
        log.warning("%d/%d Tenor thumbs missing (failed=%d timed-out=%d).",
                    failed[0]+timed_out, len(tenor_ids), failed[0], timed_out)

def calc_stats(channels, total, accum):
    """Finalize statistics from pre-computed accumulators (single-pass, no re-iteration)."""
    dms   = [c for c in channels if c["type"]=="DM"]
    srvs  = [c for c in channels if c["type"]=="SERVER"]
    # distinct servers (by guild id when channel.json gave one, else by name)
    n_servers = len({c.get("gid") or c["server"] for c in srvs if c.get("gid") or c["server"]})

    # top DM contacts (one-to-one only; group chats aren't a "contact")
    top_dms = sorted((c for c in dms if not c.get("group")), key=lambda x: -x["count"])[:10]

    # messages per server
    srv_cnt = defaultdict(int)
    for c in channels:
        if c["server"] and c["server"] != "DM":
            srv_cnt[c["server"]] += c["count"]
    top_servers = sorted(srv_cnt.items(), key=lambda x: -x[1])[:8]

    # Use pre-computed accumulators from load_messages (no second pass)
    monthly    = accum["monthly"]
    daily      = accum["daily"]
    hourly     = accum["hourly"]
    word_freq  = accum["word_freq"]
    emoji_freq = accum["emoji_freq"]
    att_ext_cnt = accum["att_ext_cnt"]

    dom_ext = att_ext_cnt.most_common(1)[0][0] if att_ext_cnt else ""

    return {
        "total":      total,
        "dms":        len(dms),
        "servers":    n_servers,
        "total_words": accum.get("total_words", 0),
        "top_dms":    top_dms,
        "top_servers":top_servers,
        "monthly":   sorted(monthly.items()),
        "daily":     sorted(daily.items()),
        "hourly":    [hourly[i] for i in range(24)],
        "words":     word_freq.most_common(40),
        "emoji":     emoji_freq.most_common(15),
        "att_images":accum["att_images"],
        "att_videos":accum["att_videos"],
        "att_files": accum["att_files"],
        "dom_ext":   dom_ext,
        "first_ts":  accum["first_ts"] or "",
        "last_ts":   accum["last_ts"]  or "",
    }

# ─── GENERATE HTML ────────────────────────────────────────
def generate_html(user, servers_idx, channels, all_msgs, stats, activity, avatar_b64, extra, av_static=None, *, output_path=None):
    print("  Δημιουργώ HTML...")

    channels_meta = channels  # already message-free; no pop needed

    av_css        = f'background-image:url("{avatar_b64}")' if avatar_b64 else "background:var(--bg3)"
    av_static_css = f'background-image:url("{av_static or avatar_b64}")' if (av_static or avatar_b64) else "background:var(--bg3)"
    has_av_js     = "true" if avatar_b64 else "false"

    # Pre-compute server colors for JS
    srv_colors = {}
    for sid, sname in servers_idx.items():
        h = name_to_color(sname)
        srv_colors[sname] = h

    nitro_until = ""
    if user.get("premium_until"):
        try:
            dt = datetime.fromisoformat(user["premium_until"].replace("Z","+00:00"))
            nitro_until = dt.strftime("%d/%m/%Y")
        except: pass

    # Per-channel JSON blocks — lazy-loaded by JS via getMsgs(id)
    def _jd_safe(v):
        return (json.dumps(v, ensure_ascii=False)
                .replace("<", "\\u003c")
                .replace(">", "\\u003e")
                .replace("\u2028", "\\u2028")
                .replace("\u2029", "\\u2029"))

    # Bug #8 fix: pop each channel's messages from all_msgs as we serialise it,
    # so the Python list is freed before the next channel is encoded.
    # This prevents holding all messages *twice* (dict + JSON string) in RAM.
    def _ch_scripts_gen(buf):
        for cid in list(buf.keys()):
            msgs = buf.pop(cid)
            yield f'<script type="application/json" id="ch-msgs-{cid}">{_jd_safe(msgs)}</script>'
            del msgs  # explicit free after serialisation

    ch_json_scripts = "\n".join(_ch_scripts_gen(all_msgs))

    # Serialize (ALL_MSGS removed — now embedded as per-channel <script> tags above)
    JS = {
        "USER":     user,
        "SERVERS":  servers_idx,
        "CHANNELS": channels_meta,
        "STATS":    {
            "total":       stats["total"],
            "dms":         stats["dms"],
            "servers":     stats["servers"],
            "total_words": stats.get("total_words", 0),
            "top_dms":     [[c["name"], c["count"], c["id"]] for c in stats["top_dms"]],
            "top_servers": stats["top_servers"],
            "monthly":     stats["monthly"],
            "daily":       stats["daily"],
            "hourly":      stats["hourly"],
            "words":       stats["words"],
            "emoji":       stats["emoji"],
            "att_images":  stats["att_images"],
            "att_videos":  stats["att_videos"],
            "att_files":   stats["att_files"],
            "dom_ext":     stats["dom_ext"],
            "first_ts":    stats["first_ts"],
            "last_ts":     stats["last_ts"],
            "voice":       activity.get("voice_connection_success", 0),
        },
        "SRV_COLORS": srv_colors,
        "NITRO_UNTIL":   nitro_until,
        "CONNECTIONS":   extra["connections"],
        "FRIENDS":       extra["friends"],
        "NOTES":         extra["notes"],
        "QUESTS":        extra["quests"],
        "NITRO_HISTORY": extra["nitro_history"],
        "PAYMENTS":      extra["payments"],
        "ORBS_BALANCE":  extra["orbs_balance"],
        "USER_MAP":        extra.get("user_map", {}),
        "SERVER_ICONS":    extra.get("server_icons", {}),
        "SERVER_CHANNELS": extra.get("server_channels", {}),
        "SERVER_WEBHOOKS": extra.get("server_webhooks", {}),
        "HARVEST_HISTORY": extra.get("harvest_history", []),
        "AD_TRAITS":       extra.get("ad_traits", {}),
        "SUPPORT_TICKETS": extra.get("support_tickets", {}),
        "DEV_APPS":        extra.get("dev_apps", []),
        "CHECKPOINT":      extra.get("checkpoint", {"years": [], "data": {}}),
        "HEATMAP":         extra.get("heatmap", {}),
        "ON_THIS_DAY":     extra.get("on_this_day", {}),
        "MILESTONES":      extra.get("milestones", []),
        "PEOPLE":          extra.get("people", {}),
        "EMOJI_IMG":       extra.get("emoji_img", {}),
        "GEN_TZ":          extra.get("gen_tz", ""),
        "GAMES":           extra.get("games", []),
        "SESSIONS":        extra.get("sessions", []),
        "POKER":           extra.get("poker", {}),
    }

    def jd(v):
            return (json.dumps(v, ensure_ascii=False)
                    .replace("<", "\\u003c")
                    .replace(">", "\\u003e")
                    .replace("\u2028", "\\u2028")
                    .replace("\u2029", "\\u2029"))

    UI = cpui.load_ui()
    FONTS_TAG = _fonts_tag()
    CHART_TAG = _vendor_script_tag(
        "chart.umd.min.js", "https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.min.js")

    # ── HTML ──────────────────────────────────────────────
    MENTION_JS = r"""      let raw = esc(m.c);
raw = parseDiscordMarkdown(raw);
let contentHtml = linkify(raw);
      contentHtml = contentHtml.replace(/&lt;@!?(\d+)&gt;/g, function(_, uid) {
        var uname = (USER_MAP && USER_MAP[uid]) ? USER_MAP[uid] : uid;
        return '<span class="mention">@' + uname + '</span>';
      });
      contentHtml = contentHtml.replace(/&lt;@&amp;(\d+)&gt;/g, function(_, rid) {
        return '<span class="mention mention-role">@' + rid + '</span>';
      });
      contentHtml = contentHtml.replace(/&lt;#(\d+)&gt;/g, function(_, cid) {
        var dch = CH_BY_ID[cid];
        var dchName = dch ? dch.name : cid;
        return '<span class="mention mention-ch">#' + dchName + '</span>';
      });
      contentHtml = contentHtml.replace(/&lt;(a?):(\w+):(\d+)&gt;/g, function(_, anim, ename, eid) {
        var eext = anim ? 'gif' : 'webp';
        var eurl = 'https://cdn.discordapp.com/emojis/' + eid + '.' + eext + '?size=32&quality=lossless';
        return '<img class="custom-emoji" src="' + eurl + '" alt=":' + ename + ':" title=":' + ename + ':" loading="lazy">';
      });
"""

    html_template = f"""<!DOCTYPE html>
<html lang="el">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="generator" content="Discord Archive Viewer {__version__}">
<title>Discord Archive · {user.get('global_name','')}</title>
<link rel="icon" type="image/x-icon" href="{ICO_B64}">
<script>
try {{
  if (localStorage.getItem('dv-theme') === 'paper') document.documentElement.dataset.theme = 'paper';
}} catch (e) {{}}
</script>
{FONTS_TAG}
{CHART_TAG}
<style>
:root,.cp{{
  color-scheme:dark;
  /* ── Surfaces: graphite, darkest at the edges of the app ── */
  --bg0:#0e0f11; --bg1:#131416; --bg2:#17181b; --bg3:#1d1e22; --bg4:#25262b; --bg5:#2f3036;
  --float:#222328;
  /* ── Ink ── */
  --text:#eceae4; --text2:#b8b6ae; --muted:#86847d; --faint:#57564f;
  --line:rgba(236,234,228,.075); --line2:rgba(236,234,228,.13); --line3:rgba(236,234,228,.24);
  --border:var(--line);
  /* ── Signal + one ink per section ── */
  --accent:#5865f2; --accent-ink:#a3aaff; --accent-wash:rgba(88,101,242,.16);
  --green:#3ecf8e; --gold:#f5b83d; --red:#f0565a;
  --blurple:var(--accent-ink); --accent3:var(--accent-ink);
  --ink-msg:#a3aaff; --ink-days:#ff9b5c; --ink-time:#7cb8ff; --ink-voice:#3ecf8e;
  --ink-people:#f5b83d; --ink-crew:#ff8fa3; --ink-server:#38c6d9; --ink-emoji:#ffd84d;
  --ink-games:#a6e05a; --ink-fun:#e8a3ff;
  --hl:rgba(245,184,61,.26);
  --focus:#a3aaff;
  /* ── Elevation: real shadows for things that float, nothing else ── */
  --elev1:0 1px 0 rgba(0,0,0,.35);
  --elev2:0 18px 40px -12px rgba(0,0,0,.7),0 2px 8px rgba(0,0,0,.35);
  /* ── Type ── */
  --font:'Sofia Sans','Segoe UI',system-ui,sans-serif;
  --display:'Sofia Sans Extra Condensed','Sofia Sans','Arial Narrow',sans-serif;   /* big numbers, posters */
  --serif:'Noto Serif Display',Georgia,'Times New Roman',serif;                    /* headings, italic */
  --mono:'JetBrains Mono',ui-monospace,'Cascadia Mono',Consolas,monospace;
  --r:6px; --r2:10px; --r3:14px; --r4:999px;
  /* ── Motion ── */
  --ease:cubic-bezier(.2,.8,.2,1);
  --ease-spring:cubic-bezier(.3,1.35,.55,1);
  --ease-io:cubic-bezier(.6,0,.3,1);
  --t1:.12s; --t2:.18s; --t3:.26s; --t4:.42s;
}}

:root[data-theme="paper"]{{
  color-scheme:light;
  --bg0:#ebe6da; --bg1:#f4efe4; --bg2:#fbf8ef; --bg3:#f1ece0; --bg4:#e8e1d3; --bg5:#dcd3c1;
  --float:#fdfaf2;
  --text:#27241f; --text2:#494439; --muted:#655e51; --faint:#70695c;
  --line:rgba(48,39,23,.14); --line2:rgba(48,39,23,.23); --line3:rgba(48,39,23,.38);
  --accent:#3f548d; --accent-ink:#364d87; --accent-wash:rgba(63,84,141,.13);
  --green:#226344; --gold:#78530d; --red:#a13240; --search-hit:#efd28d;
  --ink-msg:#405386; --ink-days:#884722; --ink-time:#305782; --ink-voice:#226344;
  --ink-people:#78530d; --ink-crew:#974054; --ink-server:#225d69; --ink-emoji:#735509;
  --ink-games:#4a641c; --ink-fun:#764381;
  --focus:#364d87;
  --elev1:0 1px 0 rgba(48,39,23,.12);
  --elev2:0 18px 40px -12px rgba(48,39,23,.35),0 2px 8px rgba(48,39,23,.14);
}}

/* ── Shared motion (used by the viewer, ui/enhance.css and ui/checkpoint.css) ── */
/* One entrance and one exit, tuned per use with custom properties:
   --dx/--dy shift, --ds scale (dv-in: from; dv-out: to). dv-grow draws bars. */
@keyframes dv-in{{from{{opacity:0;transform:translate(var(--dx,0px),var(--dy,0px)) scale(var(--ds,1))}}}}
@keyframes dv-out{{to{{opacity:0;transform:translate(var(--dx,0px),var(--dy,0px)) scale(var(--ds,1))}}}}
@keyframes dv-grow{{from{{transform:scale(var(--sx,1),var(--sy,1))}}}}
@keyframes dv-draw{{to{{stroke-dashoffset:0}}}}

*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
html,body{{
  height:100%;overflow:hidden;
  font-family:var(--font);font-size:16.5px;line-height:1.45;
  background:var(--bg0);color:var(--text);
  font-feature-settings:'ss01','kern';
  -webkit-font-smoothing:antialiased;
  user-select:none;-webkit-user-select:none;
}}
/* paper grain: the one texture, barely there */
body::after{{
  content:'';position:fixed;inset:0;z-index:0;pointer-events:none;opacity:.035;
  background-image:url("data:image/svg+xml,%3Csvg viewBox='0 0 256 256' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E");
  background-size:220px 220px;
}}
button{{cursor:pointer;font-family:inherit;color:inherit}}
a{{color:var(--accent-ink);text-decoration:none}}
a:hover{{text-decoration:underline;text-underline-offset:2px}}
:focus-visible{{outline:2px solid var(--focus);outline-offset:2px}}
::selection{{background:rgba(88,101,242,.45);color:#fff}}
::-webkit-scrollbar{{width:8px;height:8px}}
::-webkit-scrollbar-thumb{{background:var(--bg5);border-radius:8px;border:2px solid transparent;background-clip:padding-box}}
::-webkit-scrollbar-thumb:hover{{background-color:#3d3e45}}
::-webkit-scrollbar-track{{background:transparent}}

/* ── Discord markdown ── */
.spoiler{{background:var(--bg5);color:transparent;padding:0 4px 1px;border-radius:3px;cursor:pointer;transition:background var(--t2),color var(--t2)}}
.spoiler.revealed,.spoiler:hover{{background:var(--bg4);color:inherit}}
code{{font-family:var(--mono);font-size:.88em;background:var(--bg4);border:1px solid var(--line);padding:1px 5px;border-radius:4px;color:var(--text)}}
pre{{
  max-width:1000px;margin:8px 0;padding:12px 14px;overflow-x:auto;
  background:var(--bg1)!important;border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:var(--r);
  font-family:var(--mono);font-size:14px;line-height:1.5;color:var(--text);
}}
pre code{{background:none;border:0;padding:0}}
.code-fix,.code-diff .minus{{color:var(--red)!important}}
.code-diff,.code-diff .plus{{color:var(--green)!important}}
.code-yaml,.code-yml{{color:var(--ink-server)!important}}
.code-http{{color:var(--ink-days)!important}}
.code-ini{{color:var(--ink-people)!important}}
.code-css{{color:var(--ink-msg)!important}}

/* ── Layout ── */
#app{{position:relative;z-index:1;display:flex;height:100vh;overflow:hidden}}

/* ── Rail ── */
#rail{{
  width:72px;min-width:72px;position:relative;z-index:10;
  display:flex;flex-direction:column;align-items:center;gap:6px;padding:12px 0;
  background:var(--bg0);border-right:1px solid var(--line);
  overflow-y:auto;overflow-x:hidden;scrollbar-width:none;
}}
#rail::-webkit-scrollbar{{display:none}}
.rail-wrap{{position:relative;flex-shrink:0;display:flex;align-items:center}}
.rail-icon{{
  position:relative;width:48px;height:48px;flex-shrink:0;overflow:hidden;
  display:flex;align-items:center;justify-content:center;
  border-radius:50%;cursor:pointer;user-select:none;
  background:var(--bg3);color:var(--text2);
  font-size:20px;font-weight:700;letter-spacing:-.02em;
  box-shadow:inset 0 0 0 1px var(--line);
  transition:border-radius var(--t2) var(--ease),background-color var(--t2),color var(--t2),transform var(--t1) var(--ease);
}}
.rail-icon img{{width:100%!important;height:100%!important;border-radius:inherit!important;object-fit:cover}}
.rail-icon:hover,.rail-icon.active{{border-radius:16px}}
.rail-icon:hover:not(.active){{background:var(--bg4)!important;color:var(--text)}}
.rail-icon:active{{transform:translateY(1px)}}
.rail-icon.active{{background:var(--srv-color,var(--accent))!important;color:#fff;box-shadow:none}}
.rail-pill{{
  position:absolute;left:-12px;top:50%;width:4px;height:8px;margin-top:-4px;
  border-radius:0 4px 4px 0;background:var(--text);pointer-events:none;
  transform:scaleY(0);transition:transform var(--t3) var(--ease-spring);
}}
.rail-wrap:hover .rail-pill{{transform:scaleY(2.5)}}
.rail-wrap.active .rail-pill{{transform:scaleY(5)}}
.rail-sep{{width:28px;height:1px;background:var(--line2);margin:4px 0;flex-shrink:0}}

/* ── Sidebar ── */
#sidebar{{
  width:280px;min-width:248px;display:flex;flex-direction:column;overflow:hidden;
  background:var(--bg1);border-right:1px solid var(--line);
}}
#sb-search{{padding:12px 10px 8px;flex-shrink:0}}
#sb-search input,#msg-srch{{
  width:100%;height:34px;padding:0 12px;outline:none;
  font:500 13.5px var(--font);color:var(--text);
  background:var(--bg0);border:1px solid var(--line2);border-radius:var(--r);
  transition:border-color var(--t1),box-shadow var(--t2);
}}
#sb-search input:focus,#msg-srch:focus{{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-wash)}}
#sb-search input::placeholder,#msg-srch::placeholder{{color:var(--faint)}}

/* segmented controls: sidebar filter, Home tabs, Activity tabs, Checkpoint year tabs */
#sb-controls,.top-tabs,.activity-tabs,.cp-tabs{{
  display:flex;gap:2px;padding:2px;flex-shrink:0;
  background:var(--bg0);border:1px solid var(--line);border-radius:8px;
}}
#sb-controls{{margin:0 10px 8px}}
.filt-btn,.top-tab,.activity-tab,.cp-tab{{
  flex:1;height:28px;padding:0 12px;border:0;border-radius:6px;cursor:pointer;white-space:nowrap;
  font:600 12.5px var(--font);color:var(--muted);background:transparent;
  transition:background-color var(--t1),color var(--t1),box-shadow var(--t1);
}}
.top-tab,.activity-tab,.cp-tab{{flex:0 0 auto}}
.activity-tab,.cp-tab{{font-family:var(--mono);font-size:11.5px;font-weight:500;padding:0 10px;height:26px}}
.filt-btn:hover:not(.on),.top-tab:hover:not(.on),.activity-tab:hover:not(.on),.cp-tab:hover:not(.on){{color:var(--text)}}
.filt-btn:active,.top-tab:active,.activity-tab:active,.cp-tab:active{{transform:translateY(.5px)}}
.filt-btn.on,.top-tab.on,.activity-tab.on,.cp-tab.on{{color:var(--text);background:var(--bg4);box-shadow:inset 0 0 0 1px var(--line2),var(--elev1)}}

/* channel list */
#ch-list{{flex:1;overflow-y:auto;padding:4px 0 10px;border-top:1px solid var(--line)}}
.ch-section{{
  display:flex;align-items:center;gap:6px;padding:16px 14px 6px;
  font:600 12px var(--font);color:var(--muted);
}}
.ch-item{{
  position:relative;display:flex;align-items:center;gap:10px;margin:1px 8px;padding:6px 8px;
  border-radius:var(--r);cursor:pointer;transition:background-color var(--t1);
}}
.ch-item:hover{{background:var(--bg3)}}
.ch-item.sel{{background:var(--bg4);box-shadow:inset 2px 0 0 var(--accent)}}
.ch-item.sel .ch-name{{color:var(--text);font-weight:600}}
.ch-av{{
  position:relative;width:36px;height:36px;flex-shrink:0;overflow:hidden;border-radius:50%;
  display:flex;align-items:center;justify-content:center;font-size:14px;font-weight:700;color:#fff;
}}
.ch-av img{{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}}
.ch-body{{flex:1;min-width:0}}
.ch-name{{font-size:14px;font-weight:500;color:var(--text2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.ch-sub{{font:400 11.5px var(--mono);color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.ch-badge{{flex-shrink:0;font:500 11px var(--mono);font-variant-numeric:tabular-nums;color:var(--muted)}}
.ch-item.sel .ch-badge,.ch-item:hover .ch-badge{{color:var(--text2)}}

/* user panel */
#user-panel{{display:flex;align-items:center;gap:10px;padding:10px 12px;flex-shrink:0;background:var(--bg0);border-top:1px solid var(--line)}}
#u-av{{
  position:relative;width:34px;height:34px;flex-shrink:0;border-radius:50%;
  {av_css};background-size:cover;background-position:center;background-color:var(--accent);
  display:flex;align-items:center;justify-content:center;font-size:14px;font-weight:700;color:#fff;
}}
#u-av::after{{content:'';position:absolute;right:-2px;bottom:-2px;width:12px;height:12px;border-radius:50%;background:var(--green);border:3px solid var(--bg0)}}
#u-info{{flex:1;min-width:0}}
.u-name{{font-size:13.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.u-tag{{font:400 11.5px var(--mono);color:var(--muted)}}
#u-icons{{display:flex;gap:4px;flex-shrink:0}}
.u-ico{{display:grid;place-items:center;width:30px;height:30px;border-radius:var(--r);font-size:16px;cursor:pointer;color:var(--muted);transition:background-color var(--t1)}}
.u-ico:hover{{background:var(--bg4)}}

/* ── Main ── */
#main{{flex:1;display:flex;flex-direction:column;overflow:hidden;position:relative;background:var(--bg2)}}
#home{{flex:1;min-height:0;overflow-y:auto;display:flex;flex-direction:column}}
#home>*{{width:100%;max-width:1180px;margin-inline:auto;flex-shrink:0}}

/* ── Hero: masthead ── */
.hero{{display:flex;align-items:flex-end;padding:40px 32px 26px;border-bottom:1px solid var(--line)}}
.hero-main{{display:flex;align-items:center;gap:22px;width:100%}}
.hero-av{{
  position:relative;width:96px;height:96px;flex-shrink:0;border-radius:50%;
  {av_css};background-size:cover;background-position:center;background-color:var(--accent);
  display:flex;align-items:center;justify-content:center;font-size:36px;font-weight:800;color:#fff;
  box-shadow:0 0 0 1px var(--line2),0 0 0 6px var(--bg2),0 0 0 7px var(--line);
}}
.hero-av::after{{content:'';position:absolute;right:2px;bottom:2px;width:18px;height:18px;border-radius:50%;background:var(--green);border:4px solid var(--bg2)}}
.hero-info{{flex:1;min-width:0}}
.hero-name{{font-family:var(--display);font-size:clamp(44px,6vw,72px);font-weight:800;line-height:.9;letter-spacing:-.005em;overflow-wrap:anywhere}}
.hero-username{{margin-top:8px;font:400 13px var(--mono);color:var(--muted)}}
.hero-badges{{display:flex;flex-wrap:wrap;gap:6px;margin-top:14px}}
.hbadge,.orbs-badge{{
  display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 10px;cursor:default;
  font-size:12px;font-weight:600;color:var(--text2);
  border:1px solid var(--line2);border-radius:var(--r4);background:transparent;
}}
.hbadge .badge-icon{{font-size:12px;line-height:1}}
.hbadge .badge-text{{display:flex;align-items:center;gap:6px;line-height:1}}
.hbadge .badge-label{{font-weight:500;color:var(--muted)}}
.hbadge .badge-value{{font:500 11.5px var(--mono);color:var(--text)}}
.hb-nitro{{border-color:rgba(163,170,255,.35)}}
.hb-nitro .badge-value{{color:var(--accent-ink)}}
.hb-mobile,.hb-phone{{border-color:rgba(62,207,142,.3)}}
.hb-hype{{border-color:rgba(245,184,61,.32)}}
.orbs-badge{{border-color:rgba(232,163,255,.3)}}
.hbadge.hb-devapp{{position:relative;overflow:visible;border-color:rgba(163,170,255,.3)}}
.hbadge.hb-devapp .badge-value{{color:var(--accent-ink)}}
.devapp-tooltip{{
  display:none;position:absolute;top:calc(100% + 8px);left:50%;z-index:400;min-width:200px;transform:translateX(-50%);
  padding:8px 12px;white-space:nowrap;font-size:12px;line-height:1.6;color:var(--text2);
  background:var(--float);border:1px solid var(--line2);border-radius:var(--r2);box-shadow:var(--elev2);
}}
.hbadge.hb-devapp:hover .devapp-tooltip{{display:block;animation:dv-in var(--t2) var(--ease) both;--dx:-50%;--dy:-4px}}
.devapp-tip-row{{display:flex;align-items:center;gap:6px}}
.devapp-tip-bot{{font:500 9.5px var(--mono);color:var(--accent-ink);border:1px solid var(--line2);border-radius:4px;padding:0 5px}}

/* ── Figures band (Home totals) ── */
.stats-row{{
  display:grid;grid-template-columns:repeat(auto-fit,minmax(104px,1fr));
  padding:0 32px;border-bottom:1px solid var(--line);
}}
.stat-card{{display:flex;flex-direction:column;gap:4px;padding:18px 16px 18px 0;min-width:0}}
.stat-card+.stat-card{{padding-left:16px;border-left:1px solid var(--line)}}
.stat-card-body{{display:flex;flex-direction:column;gap:4px}}
.stat-card-num{{font:800 36px/1 var(--display);font-variant-numeric:tabular-nums;color:var(--text);white-space:nowrap}}
.stat-card-lbl{{font-size:12.5px;font-weight:500;color:var(--muted);white-space:nowrap}}
.stats-row2{{padding:16px 32px 0}}

/* ── Sections ── */
.sec{{padding:30px 32px 0}}
.sec.last{{padding-bottom:8px}}
#home>.sec:last-child{{padding-bottom:40px}}
.sec-title{{
  display:flex;align-items:center;gap:10px;margin-bottom:16px;
  font-family:var(--serif);font-style:italic;font-size:23px;font-weight:600;letter-spacing:-.01em;line-height:1.1;color:var(--text);
}}
.sec-title::after{{content:'';flex:1;height:1px;background:var(--line)}}

/* tiles: every flat card on Home (viewer + Checkpoint sections) */
.tile,.srv-card,.dm-row,.conn-card,.nitro-entry,.harvest-entry,.adprofile-card,.note-card,.emoji-item,.activity-box,.wordcloud,.ticket-card{{
  background:var(--bg3);border:1px solid var(--line);border-radius:var(--r2);
}}
.tile.click,.srv-card,.dm-row,.conn-card{{transition:background-color var(--t1),border-color var(--t1)}}
.tile.click:hover,.srv-card:hover,.dm-row:hover,.conn-card:hover{{background:var(--bg4);border-color:var(--line2)}}
.tile.click:active,.srv-card:active,.dm-row:active{{transform:translateY(1px)}}

/* top servers / DMs: a ranked ledger */
.srv-grid,.dm-list{{display:flex;gap:10px}}
.srv-col,.dm-col{{flex:1;min-width:0;display:flex;flex-direction:column;gap:6px}}
.srv-card,.dm-row{{display:flex;align-items:center;gap:12px;padding:10px 14px;cursor:pointer;min-width:0}}
.srv-card-ico,.dm-av{{
  width:40px;height:40px;flex-shrink:0;border-radius:var(--r2);overflow:hidden;
  display:flex;align-items:center;justify-content:center;font-size:15px;font-weight:700;color:#fff;
}}
.srv-card-ico img{{width:40px!important;height:40px!important}}
.srv-card-info,.dm-info{{flex:1;min-width:0}}
.srv-card-name,.dm-name{{font-size:14px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.srv-card-msgs,.dm-msgs{{margin-top:1px;font:400 12px var(--mono);font-variant-numeric:tabular-nums;color:var(--muted)}}
.srv-card-bar,.dm-bar-wrap{{height:2px;margin-top:8px;background:var(--line);border-radius:2px;overflow:hidden}}
.srv-card-bar-fill,.dm-bar{{height:100%;border-radius:2px;transform-origin:left;animation:dv-grow .7s var(--ease) both;--sx:0}}
.dm-bar{{background:var(--ink-people)}}
.dm-rank{{width:22px;flex-shrink:0;text-align:center;font:600 13px var(--mono);color:var(--muted)}}

/* emoji strip */
.emoji-row{{display:flex;flex-wrap:wrap;gap:6px}}
.emoji-item{{display:flex;align-items:center;gap:8px;padding:5px 10px 5px 8px;cursor:default;transition:border-color var(--t1)}}
.emoji-item:hover{{border-color:var(--line3)}}
.emoji-glyph{{font-size:20px;line-height:1}}
.emoji-cnt{{font:500 11.5px var(--mono);font-variant-numeric:tabular-nums;color:var(--muted)}}
.emoji-alt{{font-size:13px;font-weight:700;color:var(--text2)}}
.custom-emoji{{display:inline;width:22px;height:22px;margin:0 1px;vertical-align:-5px;object-fit:contain}}

/* word cloud: one typeface, weight and size carry the count */
.wordcloud{{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:center;gap:4px 14px;padding:26px 28px;overflow:hidden}}
.wc-word{{cursor:default;line-height:1.25;white-space:nowrap;color:var(--text2);letter-spacing:-.01em;transition:color var(--t1)}}
.wc-word.top{{color:var(--ink-msg)}}
.wc-word.dim{{color:var(--muted)}}
.wc-word:hover{{color:var(--text);text-decoration:underline;text-decoration-color:var(--line3);text-underline-offset:4px}}

/* activity chart */
.activity-box{{padding:18px 20px 14px}}
.activity-header{{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin-bottom:12px;flex-wrap:wrap}}
.activity-title{{font-family:var(--serif);font-style:italic;font-size:23px;font-weight:600;line-height:1.1}}
.activity-subtitle{{margin-top:2px;font-size:12.5px;color:var(--muted)}}
.activity-canvas-wrap{{position:relative}}
#c-activity{{display:block;width:100%!important;height:150px!important}}

/* linked accounts */
.conn-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:6px}}
.conn-card{{display:flex;align-items:center;gap:10px;padding:10px 12px}}
.conn-icon{{font-size:20px;flex-shrink:0}}
.conn-info{{min-width:0}}
.conn-type{{font-size:11.5px;color:var(--muted)}}
.conn-name{{font-size:13.5px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.conn-verified{{display:inline-block;margin-left:4px;font-size:10px;color:var(--green)}}

/* collapsibles (Home sections, server details, Checkpoint devices/poker) */
.collapse-btn{{
  display:inline-grid;place-items:center;width:22px;height:22px;flex-shrink:0;
  background:none;border:0;border-radius:var(--r);color:var(--muted);font-size:9px;line-height:1;
  transition:transform var(--t3) var(--ease),color var(--t1),background-color var(--t1);
}}
.sec-title:hover .collapse-btn,.srvd-sub-title:hover .collapse-btn{{color:var(--text);background:var(--bg4)}}
.collapse-btn.open{{transform:rotate(180deg)}}
.collapsible-body{{
  height:0;overflow:hidden;opacity:0;interpolate-size:allow-keywords;
  transition:height var(--t3) var(--ease),opacity var(--t2) var(--ease),visibility 0s var(--t3);visibility:hidden;
}}
.collapsible-body.open{{height:auto;opacity:1;visibility:visible;transition:height var(--t3) var(--ease),opacity var(--t3) var(--ease) .04s,visibility 0s}}

/* notes, quests, nitro, data requests, ad profile, tickets */
.notes-list{{display:flex;flex-direction:column;gap:6px}}
.note-card{{padding:9px 12px;box-shadow:inset 2px 0 0 var(--accent)}}
.note-uid{{margin-bottom:3px;font:400 11px var(--mono);color:var(--muted)}}
.note-text{{font-size:13.5px;color:var(--text2);word-break:break-word}}
.friend-stat-pill,.session-mfa,.nitro-gifted-badge,.ticket-status,.adp-theme{{
  display:inline-flex;align-items:center;flex-shrink:0;padding:1px 8px;border-radius:var(--r4);
  font:500 11px var(--mono);color:var(--text2);border:1px solid var(--line2);
}}
.friend-stat-pill{{font:600 12px var(--font);padding:3px 12px}}
.session-mfa{{color:var(--green);border-color:rgba(62,207,142,.3)}}
.quests-summary{{display:flex;gap:10px;margin-bottom:10px;align-items:center;flex-wrap:wrap}}
.quest-progress-bar{{flex:1;min-width:120px;height:4px;background:var(--line);border-radius:4px;overflow:hidden}}
.quest-progress-fill{{height:100%;background:var(--accent);border-radius:4px;transition:width .5s var(--ease)}}
.quest-pct{{flex-shrink:0;font:500 12px var(--mono);color:var(--muted)}}
.quests-list{{display:flex;flex-direction:column;max-height:220px;overflow-y:auto;border-top:1px solid var(--line)}}
.quest-row{{display:flex;align-items:center;gap:10px;padding:6px 4px;border-bottom:1px solid var(--line)}}
.quest-dot{{width:7px;height:7px;border-radius:50%;flex-shrink:0}}
.quest-dot.done{{background:var(--green)}}
.quest-dot.pend{{box-shadow:inset 0 0 0 1px var(--line3)}}
.quest-date{{flex-shrink:0;font:400 11.5px var(--mono);color:var(--muted)}}
.quest-id{{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font:400 11px var(--mono);color:var(--faint)}}

/* timelines share one look: a hairline rail with plain dots */
.nitro-timeline,.harvest-timeline{{position:relative;padding-left:22px}}
.nitro-timeline::before,.harvest-timeline::before{{content:'';position:absolute;left:6px;top:6px;bottom:6px;width:1px;background:var(--line2)}}
.nitro-entry,.harvest-entry{{position:relative;margin-bottom:8px;padding:10px 14px}}
.harvest-entry{{display:flex;align-items:center;gap:12px;padding:8px 14px}}
.nitro-entry::before,.harvest-entry::before{{
  content:'';position:absolute;left:-20px;top:16px;width:9px;height:9px;border-radius:50%;
  background:var(--bg2);box-shadow:inset 0 0 0 2px var(--accent-ink);
}}
.harvest-entry::before{{top:50%;margin-top:-4.5px}}
.nitro-entry.gifted::before{{box-shadow:inset 0 0 0 2px var(--gold)}}
.nitro-tier{{display:flex;align-items:center;gap:6px;font-size:14px;font-weight:700}}
.nitro-plan{{font:400 11.5px var(--mono);color:var(--muted)}}
.nitro-dates{{margin-top:4px;font:400 11.5px var(--mono);color:var(--text2)}}
.nitro-gifted-badge{{color:var(--gold);border-color:rgba(245,184,61,.35)}}
.harvest-summary,.tickets-summary,.adprofile-banner{{
  padding:8px 12px;font-size:13.5px;color:var(--text2);line-height:1.5;
  border-left:2px solid var(--accent);background:var(--bg3);border-radius:0 var(--r) var(--r) 0;
}}
.adprofile-banner{{margin-bottom:14px;border-left-color:var(--gold)}}
.harvest-date{{font:500 12.5px var(--mono);color:var(--text)}}
.harvest-email{{font:400 11.5px var(--mono);color:var(--muted)}}
.adprofile-card{{padding:6px 18px}}
.adp-row{{display:flex;flex-wrap:wrap;align-items:flex-start;gap:8px;padding:8px 0;border-bottom:1px solid var(--line)}}
.adp-row:last-child{{border-bottom:0}}
.adp-key{{flex-shrink:0;width:170px;padding-top:2px;font:400 12px var(--mono);color:var(--muted)}}
.adp-val{{flex:1;font-size:13.5px;font-weight:600}}
.adp-theme-wrap{{display:flex;flex-wrap:wrap;gap:5px;margin-top:4px}}
.ticket-card{{margin-bottom:6px;overflow:hidden}}
.ticket-hdr{{display:flex;align-items:center;gap:10px;padding:10px 14px;cursor:pointer;transition:background-color var(--t1)}}
.ticket-hdr:hover{{background:var(--bg4)}}
.ticket-date{{flex-shrink:0;font:400 11.5px var(--mono);color:var(--muted)}}
.ticket-status.closed{{color:var(--green);border-color:rgba(62,207,142,.3)}}
.ticket-status.open{{color:var(--gold);border-color:rgba(245,184,61,.35)}}
.ticket-status.deleted{{color:var(--muted)}}
.ticket-subject{{flex:1;font-size:13.5px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.ticket-body{{display:none;flex-direction:column;gap:8px;padding:12px 14px;background:var(--bg2);border-top:1px solid var(--line)}}
.ticket-body.open{{display:flex;animation:dv-in var(--t2) var(--ease)}}
.ticket-bubble{{max-width:80%;padding:8px 12px;font-size:13.5px;line-height:1.45;word-break:break-word;border-radius:var(--r2)}}
.ticket-bubble.user{{align-self:flex-end;background:var(--accent-wash);border:1px solid rgba(88,101,242,.35)}}
.ticket-bubble.agent{{align-self:flex-start;background:var(--bg4);border:1px solid var(--line)}}
.ticket-bubble-meta{{margin-bottom:3px;font:400 10.5px var(--mono);color:var(--muted)}}

/* ── Channel header ── */
#ch-hdr{{
  position:relative;z-index:100;flex-shrink:0;height:54px;min-height:54px;padding:0 16px;
  display:flex;align-items:center;gap:10px;overflow:visible;
  background:var(--bg2);border-bottom:1px solid var(--line);
}}
.hdr-ico{{font-size:19px;color:var(--muted);flex-shrink:0}}
.hdr-name{{font-size:16px;font-weight:700;letter-spacing:-.01em}}
.hdr-sep{{font-size:13px;color:var(--faint)}}
.hdr-srv{{font-size:13px;color:var(--muted)}}
.hdr-cnt{{
  display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 10px;cursor:default;
  font:500 12px var(--mono);font-variant-numeric:tabular-nums;color:var(--text2);
  background:var(--bg3);border:1px solid var(--line);border-radius:var(--r);
  transition:background-color var(--t1),border-color var(--t1);
}}
button.hdr-cnt{{cursor:pointer}}
button.hdr-cnt:hover{{background:var(--bg4);border-color:var(--line2)}}
#hdr-srch-btn{{margin-left:auto}}
#hdr-media-btn.active{{background:var(--accent-wash)!important;border-color:rgba(88,101,242,.5)!important;color:var(--text)!important}}

/* message search (expands inside the header) */
#msg-search-bar{{
  position:absolute;top:0;bottom:0;right:0;z-index:10;width:0;overflow:hidden;opacity:0;pointer-events:none;
  display:flex;align-items:center;gap:6px;padding:0 10px;
  background:var(--bg2);border-left:1px solid var(--line);
  transition:width var(--t3) var(--ease),opacity var(--t2) var(--ease);
}}
#msg-search-bar.visible{{width:min(420px,62%);opacity:1;pointer-events:all}}
#msg-srch{{height:30px;flex:1;min-width:0;white-space:nowrap}}
#msg-srch-count{{flex-shrink:0;min-width:44px;text-align:right;font:500 11px var(--mono);color:var(--muted);white-space:nowrap}}
#msg-srch-nav{{display:flex;gap:2px;flex-shrink:0}}
.srch-nav-btn,.srch-close-btn{{
  width:26px;height:26px;flex-shrink:0;display:grid;place-items:center;
  font-size:12px;color:var(--muted);background:transparent;border:1px solid transparent;border-radius:var(--r);
  transition:background-color var(--t1),color var(--t1);
}}
.srch-nav-btn:hover,.srch-close-btn:hover{{color:var(--text);background:var(--bg4);border-color:var(--line)}}
mark.hl{{background:var(--hl);color:inherit;border-radius:2px;padding:0 1px;box-shadow:0 1px 0 rgba(245,184,61,.6)}}
mark.hl.cur{{background:var(--search-hit,var(--gold));color:#1a1405;box-shadow:none}}

/* ── Media panel ── */
#media-panel{{
  position:absolute;top:54px;right:0;z-index:150;width:440px;max-height:calc(100vh - 116px);
  display:flex;flex-direction:column;overflow:hidden;
  background:var(--bg1);border-left:1px solid var(--line);border-bottom:1px solid var(--line);border-bottom-left-radius:var(--r2);
  box-shadow:var(--elev2);
  transform:translateX(102%);visibility:hidden;
  transition:transform var(--t3) var(--ease),visibility 0s var(--t3);
}}
#media-panel.open{{transform:none;visibility:visible;transition:transform var(--t3) var(--ease),visibility 0s}}
.mp-tabs{{display:flex;flex-shrink:0;border-bottom:1px solid var(--line)}}
.mp-tab{{
  flex:1 1 0;width:0;padding:11px 2px;cursor:pointer;user-select:none;text-align:center;
  font-size:13px;font-weight:600;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
  box-shadow:inset 0 -2px 0 transparent;transition:color var(--t1),box-shadow var(--t2) var(--ease);
}}
.mp-tab:hover{{color:var(--text2)}}
.mp-tab.active{{color:var(--text);box-shadow:inset 0 -2px 0 var(--accent)}}
.mp-body{{flex:1;overflow-y:auto;overflow-x:hidden;padding:10px}}
.mp-empty{{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:40px 20px;font-size:13.5px;color:var(--muted);text-align:center}}
.mp-empty-ico{{font-size:30px;opacity:.45}}
.mp-img-grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:3px}}
.mp-thumb{{position:relative;aspect-ratio:1;overflow:hidden;cursor:pointer;border-radius:4px;background:var(--bg0);transition:opacity var(--t1)}}
.mp-thumb:hover{{opacity:.85}}
.mp-thumb img{{display:block;width:100%;height:100%;object-fit:cover}}
.mp-thumb-gif{{position:absolute;right:4px;bottom:4px;padding:1px 4px;border-radius:3px;font:700 9px var(--mono);color:#fff;background:rgba(0,0,0,.72)}}
.mp-vid-item,.mp-link-item,.mp-file-item{{display:flex;align-items:center;gap:10px;margin-bottom:2px;padding:8px;border-radius:var(--r);transition:background-color var(--t1)}}
.mp-vid-item,.mp-file-item{{cursor:pointer}}
.mp-link-item{{align-items:flex-start;text-decoration:none}}
.mp-vid-item:hover,.mp-link-item:hover,.mp-file-item:hover{{background:var(--bg4);text-decoration:none}}
.mp-vid-thumb{{width:60px;height:40px;flex-shrink:0;overflow:hidden;display:flex;align-items:center;justify-content:center;font-size:20px;border-radius:5px;background:var(--bg0)}}
.mp-vid-thumb video{{width:100%;height:100%;object-fit:cover}}
.mp-vid-name,.mp-file-name{{font-size:12.5px;color:var(--text2);line-height:1.3}}
.mp-vid-name{{word-break:break-all}}
.mp-vid-size,.mp-file-ext{{margin-top:2px;font:400 10.5px var(--mono);color:var(--muted)}}
.mp-link-ico-svg{{width:20px;height:20px;flex-shrink:0;display:flex;align-items:center;justify-content:center}}
.mp-link-ico-svg svg{{width:20px;height:20px}}
.mp-link-url{{font:400 11.5px/1.4 var(--mono);color:var(--accent-ink);word-break:break-all}}
.mp-link-url:hover{{text-decoration:underline}}
.mp-file-ico{{width:36px;height:36px;flex-shrink:0;overflow:hidden;display:flex;align-items:center;justify-content:center;border-radius:6px}}
.mp-file-ico svg{{width:32px;height:32px}}
.mp-file-info{{flex:1;min-width:0}}
.mp-file-name{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}

/* ── Date range picker ── */
#date-range-picker{{
  display:none;position:absolute;top:60px;left:50%;z-index:200;width:640px;max-width:96vw;overflow:hidden;user-select:none;
  transform:translateX(-50%);background:var(--float);border:1px solid var(--line2);border-radius:var(--r3);box-shadow:var(--elev2);
}}
#date-range-picker.visible{{display:block;animation:dv-in var(--t2) var(--ease) both;--dx:-50%;--dy:-6px}}
.drp-bar{{display:flex;align-items:center;gap:8px;padding:10px 14px;border-bottom:1px solid var(--line)}}
.drp-field{{
  flex:1;display:flex;align-items:center;gap:8px;padding:6px 10px;cursor:pointer;
  background:var(--bg1);border:1px solid var(--line2);border-radius:var(--r);transition:border-color var(--t1),box-shadow var(--t2);
}}
.drp-field.focus{{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-wash)}}
.drp-field-ico{{font-size:13px;color:var(--muted)}}
.drp-field-val{{min-width:80px;font:500 12.5px var(--mono);color:var(--text)}}
.drp-field-val.empty{{color:var(--faint)}}
.drp-sep{{flex-shrink:0;font-size:14px;color:var(--faint)}}
.drp-bar-actions{{display:flex;gap:6px;margin-left:4px;flex-shrink:0}}
.drp-apply,.drp-clear{{height:32px;padding:0 14px;border-radius:var(--r);font:600 12.5px var(--font);transition:background-color var(--t1),border-color var(--t1),transform var(--t1)}}
.drp-apply{{color:#fff;background:var(--accent);border:1px solid var(--accent)}}
.drp-apply:hover{{background:#4752c4}}
.drp-clear{{color:var(--text2);background:transparent;border:1px solid var(--line2)}}
.drp-clear:hover{{background:var(--bg4);color:var(--text)}}
.drp-apply:active,.drp-clear:active{{transform:translateY(1px)}}
.drp-cals{{display:flex}}
.drp-cal{{flex:1;padding:14px 16px}}
.drp-cal+.drp-cal{{border-left:1px solid var(--line)}}
.drp-cal-head{{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px}}
.drp-cal-title{{font-size:13.5px;font-weight:700;cursor:pointer;transition:color var(--t1)}}
.drp-cal-title:hover{{color:var(--accent-ink)}}
.drp-nav{{
  width:28px;height:28px;display:grid;place-items:center;line-height:1;cursor:pointer;
  font-size:14px;color:var(--muted);background:transparent;border:1px solid var(--line2);border-radius:var(--r);
  transition:background-color var(--t1),color var(--t1);
}}
.drp-nav:hover{{background:var(--bg4);color:var(--text)}}
.drp-nav.ghost{{visibility:hidden}}
.drp-weekdays{{display:grid;grid-template-columns:repeat(7,1fr);margin-bottom:4px}}
.drp-wd{{padding:4px 0;text-align:center;font:500 10.5px var(--mono);color:var(--muted)}}
.drp-days{{display:grid;grid-template-columns:repeat(7,1fr);gap:2px}}
.drp-day{{
  position:relative;z-index:1;aspect-ratio:1;display:flex;align-items:center;justify-content:center;cursor:pointer;
  font:400 12px var(--mono);color:var(--text2);border-radius:var(--r);transition:background-color var(--t1),color var(--t1);
}}
.drp-day:hover:not(.empty):not(.other-month){{background:var(--bg5);color:var(--text)}}
.drp-day.other-month{{color:var(--faint);cursor:default}}
.drp-day.empty{{pointer-events:none}}
.drp-day.today{{color:var(--accent-ink);font-weight:700}}
.drp-day.today::after{{content:'';position:absolute;bottom:4px;left:50%;width:3px;height:3px;margin-left:-1.5px;border-radius:50%;background:currentColor}}
.drp-day.in-range{{background:var(--accent-wash);border-radius:0;color:var(--text)}}
.drp-day.in-range.range-row-start{{border-radius:var(--r) 0 0 var(--r)}}
.drp-day.in-range.range-row-end{{border-radius:0 var(--r) var(--r) 0}}
.drp-day.sel-start,.drp-day.sel-end{{z-index:2;background:var(--accent)!important;color:#fff!important;font-weight:700;border-radius:var(--r)}}
.drp-day.sel-start.has-end{{border-radius:var(--r) 0 0 var(--r)}}
.drp-day.sel-end.has-start{{border-radius:0 var(--r) var(--r) 0}}
.drp-footer{{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;border-top:1px solid var(--line);background:var(--bg3)}}
.drp-hint{{font-size:12px;color:var(--muted)}}
.drp-shortcut-row{{display:flex;gap:4px;flex-wrap:wrap}}
.drp-shortcut{{
  padding:4px 10px;cursor:pointer;font:500 11.5px var(--font);color:var(--text2);
  background:transparent;border:1px solid var(--line2);border-radius:var(--r4);transition:background-color var(--t1),color var(--t1),border-color var(--t1);
}}
.drp-shortcut:hover{{background:var(--bg4);color:var(--text);border-color:var(--line3)}}

/* ── Messages ── */
#msgs{{flex:1;overflow-y:auto;display:flex;flex-direction:column;padding:8px 0 6px}}
.date-sep{{
  display:flex;align-items:center;gap:12px;padding:14px 16px 8px;user-select:none;
  font:500 12px var(--mono);color:var(--muted);
}}
.date-sep::before,.date-sep::after{{content:'';flex:1;height:1px;background:var(--line)}}
.msg{{position:relative;display:flex;gap:16px;padding:3px 16px;transition:background-color 80ms}}
.msg:not(.cont){{margin-top:10px}}
.msg:hover{{background:rgba(236,234,228,.025)}}
.msg.cont{{padding-top:1px}}
.msg-av-col{{width:44px;flex-shrink:0}}
.msg-av{{
  width:40px;height:40px;margin-top:2px;flex-shrink:0;border-radius:50%;
  {av_static_css};background-size:cover;background-position:center;background-color:var(--accent);
  display:flex;align-items:center;justify-content:center;font-size:15px;font-weight:700;color:#fff;
}}
.msg:hover .msg-av.has-gif{{background-image:url("{avatar_b64}")!important}}
.msg.cont .msg-av{{visibility:hidden;height:0;margin:0}}
.msg-ts-hover{{
  position:absolute;left:0;top:50%;width:58px;padding-right:6px;transform:translateY(-50%);
  text-align:right;font:400 10.5px var(--mono);color:var(--faint);opacity:0;pointer-events:none;user-select:none;
  transition:opacity var(--t1);
}}
.msg.cont:hover .msg-ts-hover{{opacity:1}}
.msg-body{{flex:1;min-width:0}}
.msg-header{{display:flex;align-items:baseline;gap:10px;margin-bottom:2px}}
.msg-author{{font-size:15.5px;font-weight:700;line-height:1.2;color:var(--accent-ink)}}
.msg-ts{{font:400 11.5px var(--mono);color:var(--muted)}}
.msg-content{{
  font-size:15.5px;line-height:1.5;color:var(--text);word-break:break-word;white-space:pre-wrap;
  user-select:text;-webkit-user-select:text;
}}

/* mentions */
.mention{{display:inline;padding:0 3px;border-radius:3px;cursor:default;font-weight:600;font-size:.95em;color:var(--accent-ink);background:var(--accent-wash)}}
.mention-ch{{color:var(--ink-server);background:rgba(56,198,217,.12)}}
.mention-role{{color:var(--accent-ink);background:var(--accent-wash)}}

/* attachments: one frame for images, GIFs, videos and embeds */
.att-img,.att-gif-wrap,.att-video-wrap,.att-tenor{{
  position:relative;display:inline-block;max-width:560px;margin-top:8px;overflow:hidden;
  border:1px solid var(--line2);border-radius:var(--r2);background:var(--bg0);
}}
.att-gif-wrap,.att-video-wrap{{width:100%}}
.att-img{{cursor:zoom-in;transition:border-color var(--t1)}}
.att-img:hover{{border-color:var(--line3)}}
.att-img img{{display:block;max-width:100%;max-height:400px;object-fit:contain}}
.att-gif-wrap img{{display:block;width:100%;max-height:380px;object-fit:contain;cursor:pointer}}
.att-file,.att-voice{{
  display:inline-flex;align-items:center;gap:10px;margin-top:6px;max-width:420px;
  background:var(--bg3);border:1px solid var(--line2);border-radius:var(--r2);
  transition:border-color var(--t1),background-color var(--t1);
}}
.att-file{{padding:10px 14px;font:500 13px var(--mono);color:var(--accent-ink);text-decoration:none}}
.att-file:hover{{border-color:var(--line3);background:var(--bg4);text-decoration:none}}
.att-voice{{width:100%;padding:8px 12px;margin-top:8px;border-radius:var(--r4)}}
.att-voice:hover{{border-color:var(--line3)}}
.att-voice-ico{{font-size:20px;flex-shrink:0;line-height:1;color:var(--accent-ink)}}
.aud-play-btn{{
  width:32px;height:32px;flex-shrink:0;display:grid;place-items:center;padding-left:2px;
  font-size:13px;color:#fff;background:var(--accent);border:0;border-radius:50%;
  transition:transform var(--t1) var(--ease),background-color var(--t1);
}}
.aud-play-btn:hover{{background:#4752c4}}
.aud-play-btn:active{{transform:scale(.92)}}
.aud-progress-wrap{{position:relative;flex:1;min-width:0;height:4px;cursor:pointer;background:var(--line2);border-radius:4px}}
.aud-progress-fill{{position:absolute;left:0;top:0;bottom:0;width:0%;pointer-events:none;background:var(--accent-ink);border-radius:4px;transition:width .1s linear}}
.aud-progress-thumb,.vid-progress-thumb{{
  position:absolute;top:50%;left:0%;width:12px;height:12px;pointer-events:none;border-radius:50%;background:#fff;
  box-shadow:0 1px 4px rgba(0,0,0,.5);transform:translate(-50%,-50%) scale(0);transition:transform var(--t1) var(--ease-spring);
}}
.att-voice:hover .aud-progress-thumb,.vid-progress-wrap:hover .vid-progress-thumb{{transform:translate(-50%,-50%) scale(1)}}
.aud-time,.vid-time{{flex-shrink:0;font:400 11px var(--mono);font-variant-numeric:tabular-nums}}
.aud-time{{min-width:36px;text-align:right;color:var(--muted)}}
.aud-vol-wrap{{display:flex;align-items:center;gap:5px;flex-shrink:0;max-width:0;overflow:hidden;opacity:0;transition:max-width var(--t3) var(--ease),opacity var(--t2)}}
.att-voice:hover .aud-vol-wrap{{max-width:90px;opacity:1}}
.aud-vol-btn,.vid-vol-btn,.vid-action-btn{{flex-shrink:0;padding:0;line-height:1;background:none;border:0;cursor:pointer;transition:color var(--t1),opacity var(--t1)}}
.aud-vol-btn{{width:18px;font-size:14px;color:var(--muted)}}
.aud-vol-btn:hover{{color:var(--text)}}
.aud-vol-slider,.vid-slider{{-webkit-appearance:none;appearance:none;height:3px;border-radius:3px;outline:none;cursor:pointer;flex-shrink:0}}
.aud-vol-slider{{width:60px;background:linear-gradient(to right,var(--accent-ink) 0 var(--avol,100%),var(--line3) var(--avol,100%) 100%)}}
.vid-slider{{width:72px;background:linear-gradient(to right,rgba(255,255,255,.9) 0 var(--vol-pct,100%),rgba(255,255,255,.22) var(--vol-pct,100%) 100%)}}
.aud-vol-slider::-webkit-slider-thumb,.vid-slider::-webkit-slider-thumb{{-webkit-appearance:none;width:11px;height:11px;border-radius:50%;background:#fff;cursor:pointer}}
.aud-vol-slider::-moz-range-thumb,.vid-slider::-moz-range-thumb{{width:11px;height:11px;border:0;border-radius:50%;background:#fff;cursor:pointer}}
.aud-vol-slider::-moz-range-progress{{height:3px;border-radius:3px;background:var(--accent-ink)}}
.vid-slider::-moz-range-progress{{height:3px;border-radius:3px;background:rgba(255,255,255,.9)}}

/* tenor embed */
.att-tenor{{max-width:420px;cursor:default;user-select:none}}
.att-tenor iframe{{display:block;width:420px;max-width:100%;height:280px;border:0;pointer-events:none}}
.att-tenor-thumb{{position:absolute;inset:0;z-index:2;pointer-events:none;background-size:cover;background-position:center;transition:opacity var(--t3)}}
.att-tenor.loaded .att-tenor-thumb{{opacity:0}}
.att-tenor-overlay{{position:absolute;inset:0;z-index:3;display:flex;align-items:center;justify-content:center;pointer-events:none;background:rgba(0,0,0,.25);transition:opacity var(--t2)}}
.att-tenor:hover .att-tenor-overlay{{opacity:0}}
.att-tenor.loaded .att-tenor-overlay{{display:none}}
.att-tenor-play-icon{{display:flex;align-items:center;justify-content:center;width:56px;height:28px;transition:transform var(--t2) var(--ease)}}
.att-tenor:hover .att-tenor-play-icon{{transform:scale(1.06)}}

/* GIF + video players */
.gif-play-btn,.vid-play-btn{{
  position:absolute;top:50%;left:50%;z-index:4;display:flex;align-items:center;justify-content:center;
  cursor:pointer;user-select:none;pointer-events:none;opacity:0;transform:translate(-50%,-50%) scale(.9);
  transition:opacity var(--t2) var(--ease),transform var(--t2) var(--ease-spring),background-color var(--t1);
}}
.gif-play-btn{{width:48px;height:48px}}
.vid-play-btn{{width:52px;height:52px;font-size:20px;color:#fff;border-radius:50%;background:rgba(0,0,0,.62);border:1px solid rgba(255,255,255,.3)}}
.att-gif-wrap:hover .gif-play-btn,.att-video-wrap:hover .vid-play-btn,.att-video-wrap.paused .vid-play-btn{{opacity:1;transform:translate(-50%,-50%);pointer-events:auto}}
.vid-play-btn:hover{{background:var(--accent)!important}}
.gif-play-btn:active,.vid-play-btn:active{{transform:translate(-50%,-50%) scale(.92)!important}}
.att-video-wrap{{background:#000}}
.att-video-wrap video{{display:block;width:100%;max-height:380px;object-fit:contain;cursor:pointer}}
.vid-progress-wrap{{position:absolute;left:0;right:0;bottom:44px;z-index:6;height:4px;cursor:pointer;opacity:0;transition:opacity var(--t2),height var(--t1),bottom var(--t1)}}
.att-video-wrap:hover .vid-progress-wrap{{opacity:1}}
.att-video-wrap:hover .vid-progress-wrap:hover{{height:6px;bottom:43px}}
.vid-progress-bg{{position:absolute;inset:0;overflow:hidden;border-radius:4px;background:rgba(255,255,255,.22)}}
.vid-progress-fill{{width:0%;height:100%;pointer-events:none;background:var(--accent-ink);border-radius:4px;transition:width .1s linear}}
.vid-progress-thumb{{z-index:7}}
:fullscreen .vid-progress-wrap,:-webkit-full-screen .vid-progress-wrap{{display:none}}
.att-video-wrap:fullscreen,.att-video-wrap:-webkit-full-screen{{
  width:100vw!important;max-width:100vw!important;height:100vh!important;border-radius:0!important;background:#000!important;
  display:flex!important;flex-direction:column!important;align-items:center!important;justify-content:center!important;
}}
.att-video-wrap:fullscreen video,.att-video-wrap:-webkit-full-screen video{{width:100%!important;height:100%!important;max-height:100vh!important;object-fit:contain!important}}
.vid-controls{{
  position:absolute;left:0;right:0;bottom:0;z-index:5;display:flex;align-items:center;gap:8px;padding:6px 12px 8px;
  background:linear-gradient(0deg,rgba(0,0,0,.82),transparent);opacity:0;transition:opacity var(--t2)
}}
.att-video-wrap:hover .vid-controls{{opacity:1}}
.vid-vol-btn{{font-size:16px;color:#fff;opacity:.8}}
.vid-vol-btn:hover,.vid-action-btn:hover{{opacity:1;color:#fff}}
.vid-slider:hover{{height:5px}}
.vid-time{{margin-left:auto;white-space:nowrap;user-select:none;color:rgba(255,255,255,.78)}}
.vid-action-btn{{padding:0 2px;font-size:15px;color:rgba(255,255,255,.78);opacity:.85}}

/* ── Bottom nav (pagination) ── */
#nav-area{{position:sticky;bottom:0;z-index:100;display:flex;flex-direction:column;background:var(--bg2);border-top:1px solid var(--line)}}
#nav-progress{{display:none;flex-direction:column;gap:3px;padding:6px 16px 0}}
#nav-progress.active{{display:flex}}
#nav-progress-bar{{height:2px;overflow:hidden;border-radius:2px;background:var(--line)}}
#nav-progress-fill{{width:0%;height:100%;border-radius:2px;background:var(--accent-ink);transition:width .1s linear}}
#nav-progress-lbl{{text-align:right;line-height:1;font:400 10px var(--mono);color:var(--muted)}}
#nav-buttons{{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 14px}}
.nav-group{{display:flex;gap:6px}}
.btn-nav,#btm-load-all-btn{{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;height:30px;padding:0 12px;flex-shrink:0;
  white-space:nowrap;user-select:none;cursor:pointer;
  font:500 12px var(--mono);color:var(--text2);background:var(--bg3);border:1px solid var(--line2);border-radius:var(--r);
  transition:background-color var(--t1),color var(--t1),border-color var(--t1),transform var(--t1);
}}
.btn-nav .nav-arrow{{font-size:14px;line-height:1}}
.btn-nav:hover:not(:disabled),#btm-load-all-btn:hover{{background:var(--bg4);color:var(--text);border-color:var(--line3)}}
.btn-nav:active:not(:disabled),#btm-load-all-btn:active{{transform:translateY(1px)}}
.btn-nav:disabled{{opacity:.35;cursor:not-allowed}}
#btm-load-all-btn{{display:none;color:var(--accent-ink);border-color:rgba(163,170,255,.35)}}
.nav-lbl{{font:500 11.5px var(--mono)}}
#load-area{{display:none!important}}

/* ── Floating surfaces: context menu, modals ── */
#ctx-menu{{
  position:fixed;z-index:9998;display:none;min-width:220px;max-width:320px;padding:5px;user-select:none;
  background:var(--float);border:1px solid var(--line2);border-radius:var(--r2);box-shadow:var(--elev2);
}}
#ctx-menu.open{{display:block;animation:dv-in var(--t1) var(--ease) both;--ds:.96}}
#ctx-menu .ctx-title{{
  margin:0 0 4px;padding:6px 9px 7px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
  font:500 11.5px var(--mono);color:var(--muted);border-bottom:1px solid var(--line);
}}
.ctx-item{{
  position:relative;display:flex;align-items:center;gap:10px;padding:7px 9px;cursor:pointer;outline:none;
  font-size:13.5px;font-weight:500;color:var(--text2);border-radius:var(--r);transition:background-color 60ms,color 60ms;
}}
.ctx-item:hover,.ctx-item:focus{{background:var(--accent);color:#fff}}
.ctx-item.danger:hover,.ctx-item.danger:focus{{background:var(--red)}}
.ctx-ico{{width:18px;flex-shrink:0;text-align:center;font-size:14px}}
.ctx-lbl{{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.ctx-hint{{margin-left:14px;font:500 10.5px var(--mono);color:var(--muted)}}
.ctx-item:hover .ctx-hint,.ctx-item:focus .ctx-hint{{color:rgba(255,255,255,.75)}}
.ctx-sep{{height:1px;margin:4px 6px;background:var(--line)}}

/* modal backdrops share one look and one entrance */
#lb,#settings-modal,#srv-detail-modal{{position:fixed;inset:0;align-items:center;justify-content:center;background:rgba(6,6,8,.72)}}
#lb.open,#settings-modal.open,#srv-detail-modal{{animation:dv-in var(--t2) var(--ease) both}}
.settings-panel,.srvd-panel,#lb.open img,#lb.open video{{animation:dv-in var(--t3) var(--ease) both;--dy:10px;--ds:.985}}
.settings-panel,.srvd-panel{{background:var(--bg2);border:1px solid var(--line2);border-radius:var(--r3);box-shadow:var(--elev2);overflow:hidden}}

/* lightbox */
#lb{{display:none;z-index:999;cursor:zoom-out;background:rgba(6,6,8,.92)}}
#lb.open{{display:flex}}
#lb img{{max-width:90vw;max-height:80vh;object-fit:contain;border-radius:var(--r2)}}
#lb-close{{
  position:fixed;bottom:28px;left:50%;transform:translateX(-50%);height:40px;padding:0 20px;
  display:flex;align-items:center;gap:8px;white-space:nowrap;user-select:none;cursor:pointer;
  font-size:14px;font-weight:600;color:var(--text);background:var(--float);border:1px solid var(--line2);border-radius:var(--r4);
  transition:background-color var(--t1);
}}
#lb-close:hover{{background:var(--bg5)}}

/* settings */
#settings-modal{{display:none;z-index:9999}}
#settings-modal.open{{display:flex}}
.settings-panel{{width:calc(100% - 24px);max-width:420px}}
.settings-header{{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid var(--line);font-size:16px;font-weight:700}}
.settings-close,.srvd-close{{
  width:30px;height:30px;display:grid;place-items:center;line-height:1;
  font-size:15px;color:var(--muted);background:none;border:0;border-radius:var(--r);transition:background-color var(--t1),color var(--t1);
}}
.settings-close:hover,.srvd-close:hover{{color:var(--text);background:var(--bg4)}}
.settings-body{{padding:20px}}
.settings-row{{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 16px}}
.settings-row + .settings-row{{margin-top:16px}}
.settings-label{{font-size:14px;font-weight:600}}
.settings-options{{display:flex;gap:6px;flex-wrap:wrap}}
.settings-opt{{
  padding:7px 12px;font-size:13px;font-weight:600;color:var(--text2);
  background:transparent;border:1px solid var(--line2);border-radius:var(--r);transition:background-color var(--t1),border-color var(--t1),color var(--t1);
}}
.settings-opt:hover{{background:var(--bg4);color:var(--text)}}
.settings-opt.active{{color:var(--text);background:var(--accent-wash);border-color:var(--accent)}}
.settings-ver{{margin-top:18px;padding-top:12px;border-top:1px solid var(--line);text-align:center;font:400 11px var(--mono);color:var(--muted)}}

/* server icons + server detail */
.srv-icon-img{{width:40px;height:40px;flex-shrink:0;object-fit:cover;border-radius:var(--r2)}}
.srv-icon-placeholder{{width:40px;height:40px;flex-shrink:0;display:flex;align-items:center;justify-content:center;font-size:16px;font-weight:700;color:#fff;border-radius:var(--r2)}}
#srv-detail-modal{{z-index:500;padding:24px}}
.srvd-panel{{display:flex;flex-direction:column;width:100%;max-width:600px;max-height:80vh}}
.srvd-header{{display:flex;align-items:center;gap:14px;flex-shrink:0;padding:18px 20px 14px;border-bottom:1px solid var(--line)}}
.srvd-icon-wrap{{flex-shrink:0}}
.srvd-info{{flex:1;min-width:0}}
.srvd-name{{font-size:18px;font-weight:800;letter-spacing:-.01em}}
.srvd-meta{{margin-top:2px;font:400 12px var(--mono);color:var(--muted)}}
.srvd-body{{flex:1;overflow-y:auto;padding:12px 20px 20px}}
.srvd-sub-title{{
  display:flex;align-items:center;gap:6px;margin-bottom:6px;padding:6px 0 8px;
  font-size:13.5px;font-weight:700;border-bottom:1px solid var(--line);
}}
.srvd-cat{{padding:12px 0 4px;font-size:12px;font-weight:600;color:var(--muted)}}
.srvd-ch-row{{display:flex;align-items:center;gap:6px;padding:4px 6px 4px 16px;font-size:13.5px;color:var(--text2);border-radius:var(--r);transition:background-color var(--t1)}}
.srvd-ch-row:hover{{background:var(--bg4)}}
.srvd-ch-ico{{width:18px;flex-shrink:0;text-align:center;font-size:14px}}
.srvd-ch-name{{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.srvd-ch-badge{{flex-shrink:0;font:500 11px var(--mono);font-variant-numeric:tabular-nums;color:var(--muted)}}
.srvd-wh-row{{display:flex;align-items:center;gap:10px;margin-bottom:4px;padding:8px 10px;border-radius:var(--r);transition:background-color var(--t1)}}
.srvd-wh-row:hover{{background:var(--bg4)}}
.srvd-wh-av,.srvd-wh-av-ph{{width:32px;height:32px;flex-shrink:0;border-radius:50%;object-fit:cover;background:var(--bg4)}}
.srvd-wh-av-ph{{display:flex;align-items:center;justify-content:center;font-size:14px}}
.srvd-wh-info{{flex:1;min-width:0}}
.srvd-wh-name{{font-size:13.5px;font-weight:600}}
.srvd-wh-type{{font:400 11px var(--mono);color:var(--muted)}}
.srvd-body .collapsible-body.open{{max-height:600px;overflow-y:auto}}

/* toast */
.dv-toast{{
  position:fixed;left:50%;bottom:24px;z-index:10060;pointer-events:none;
  padding:9px 16px;font:500 13px var(--font);color:var(--text);
  background:var(--float);border:1px solid var(--line2);border-radius:var(--r);box-shadow:var(--elev2);
  opacity:0;transform:translate(-50%,8px);transition:opacity var(--t2) var(--ease),transform var(--t2) var(--ease);
}}
.dv-toast.on{{opacity:1;transform:translate(-50%,0)}}

/* ── Loading screen ── */
#loading-screen{{
  position:fixed;inset:0;z-index:99999;display:flex;flex-direction:column;align-items:flex-start;justify-content:center;gap:14px;
  padding:0 max(32px,calc(50vw - 160px));background:var(--bg0);
  transition:opacity .3s var(--ease),visibility 0s .3s;
}}
#loading-screen.done{{opacity:0;visibility:hidden;pointer-events:none}}
.ld-title{{font-family:var(--display);font-size:44px;font-weight:800;line-height:1}}
.ld-sub{{font:400 12.5px var(--mono);color:var(--muted)}}
.ld-bar-wrap{{width:320px;max-width:100%;height:2px;overflow:hidden;background:var(--line)}}
.ld-bar{{width:100%;height:100%;background:var(--text);transform-origin:left;animation:dv-load 1.4s var(--ease-io) both}}
@keyframes dv-load{{0%{{transform:scaleX(0)}}60%{{transform:scaleX(.7)}}100%{{transform:scaleX(.96)}}}}

/* ── Small screens ── */
@media (max-width:900px){{
  .srv-grid,.dm-list{{flex-direction:column}}
  .hero{{padding:28px 20px 20px}}
  .stats-row{{padding:0 20px}}
  .sec{{padding:24px 20px 0}}
  .stats-row2{{padding:14px 20px 0}}
}}

/* ── Reduced motion: one switch for the whole viewer, enhance and Checkpoint ── */
@media (prefers-reduced-motion:reduce){{
  *,*::before,*::after{{
    animation-duration:.01ms!important;animation-delay:0s!important;animation-iteration-count:1!important;
    transition-duration:.01ms!important;transition-delay:0s!important;scroll-behavior:auto!important;
  }}
}}
{UI["css"]}
</style>
</head>
<body>
<!-- LOADING SCREEN -->
<div id="loading-screen">
  <div class="ld-title">Discord Archive</div>
  <div class="ld-bar-wrap"><div class="ld-bar"></div></div>
  <div class="ld-sub">Loading your data…</div>
</div>
<div id="app">

<!-- RAIL -->
<div id="rail">
  <div class="rail-wrap active" id="rail-home-wrap">
    <div class="rail-pill"></div>
    <div class="rail-icon active" id="rail-home" data-tip="Home" onclick="showHome(this)">
      🏠
    </div>
  </div>
  <div class="rail-sep"></div>
  <div id="rail-srvs"></div>
</div>

<!-- SIDEBAR -->
<div id="sidebar">
  <div id="sb-search">
    <input id="srch" placeholder="🔍 Αναζήτηση..." data-i18n-ph="search-sidebar" />
  </div>
  <div id="sb-controls">
    <button class="filt-btn" onclick="setFilt(this,'DM')">DM</button>
    <button class="filt-btn" onclick="setFilt(this,'FRIENDS')">Friends</button>
    <button class="filt-btn" onclick="setFilt(this,'SERVER')">Server</button>
  </div>
  <div id="ch-list"></div>
  <div id="user-panel">
    <div id="u-av"></div>
    <div id="u-info">
      <div class="u-name" id="u-name-el"></div>
      <div class="u-tag"  id="u-tag-el"></div>
    </div>
    <div id="u-icons">
      <span class="u-ico" title="Ρυθμίσεις / Settings" onclick="openSettings()" id="settings-btn" style="font-size:18px;width:24px">⚙️</span>
    </div>
  </div>
</div>

<!-- MAIN -->
<div id="main">

  <!-- HOME SCREEN -->
  <div id="home" style="display:flex">
    <!-- Hero -->
    <div class="hero">
      <div class="hero-main">
        <div class="hero-av" id="hero-av-el"></div>
        <div class="hero-info">
          <div class="hero-name" id="hero-name-el"></div>
          <div class="hero-username" id="hero-user-el"></div>
          <div class="hero-badges" id="hero-badges-el"></div>
        </div>
      </div>
    </div>

    <!-- Stat cards (single row) -->
    <div class="stats-row" id="stats-row-el"></div>

    <!-- Top Emoji (stats-row2 — immediately under stat cards) -->
    <div class="stats-row2" id="stats-row2-el">
      <div class="emoji-row" id="emoji-row-el"></div>
    </div>

    <!-- Top Servers + Top DMs combined toggle box -->
    <div class="sec">
      <div class="sec-title" style="margin-bottom:10px">
        <div class="top-tabs">
          <button class="top-tab on" id="tab-servers" onclick="switchTopTab('servers')">🏆 Top Servers</button>
          <button class="top-tab" id="tab-dms" onclick="switchTopTab('dms')">👥 Top DMs</button>
        </div>
      </div>
      <div id="panel-servers">
        <div class="srv-grid" id="srv-grid-el"></div>
      </div>
      <div id="panel-dms" style="display:none">
        <div class="dm-list" id="dm-list-el"></div>
      </div>
    </div>

    <!-- Word Cloud -->
    <div class="sec">
      <div class="sec-title" data-i18n="sec-wc">💬 Word Cloud</div>
      <div class="wordcloud" id="wordcloud-el"></div>
    </div>

    <!-- Activity Chart (single box, with tabs) -->
    <div class="sec last">
      <div class="activity-box">
        <div class="activity-header">
          <div class="activity-title-wrap">
            <div class="activity-title" data-i18n="activity-title">Activity</div>
            <div class="activity-subtitle" id="activity-subtitle-el" data-i18n="act-sub-month">Μηνύματα ανά μήνα, από την αρχή</div>
          </div>
          <div class="activity-tabs">
            <button class="activity-tab on" onclick="setActivityTab(this,'month')">All Time</button>
            <button class="activity-tab" onclick="setActivityTab(this,'90d')">90 Days</button>
            <button class="activity-tab" onclick="setActivityTab(this,'30d')">Month</button>
            <button class="activity-tab" onclick="setActivityTab(this,'7d')">Week</button>
            <button class="activity-tab" onclick="setActivityTab(this,'hour')">Hour</button>
          </div>
        </div>
        <div class="activity-canvas-wrap">
          <canvas id="c-activity" height="150"></canvas>
        </div>
      </div>
    </div>
    <!-- ── LINKED ACCOUNTS ─────────────────── -->
    <div class="sec" id="sec-connections" style="display:none">
      <div class="sec-title" data-gr="🔗 Σύνδεσμοι Λογαριασμών" data-en="🔗 Linked Accounts">🔗 Linked Accounts</div>
      <div class="conn-grid" id="connections-el"></div>
    </div>

    {UI["home_html"]}


    <!-- ── NOTES (collapsible) ────────────── -->
    <div class="sec" id="sec-notes" style="display:none">
      <div class="sec-title" style="cursor:pointer" onclick="toggleCollapse('notes-body','notes-chevron')">📝 Notes on Users<button class="collapse-btn" id="notes-chevron">▼</button></div>
      <div class="collapsible-body" id="notes-body">
        <div class="notes-list" id="notes-el"></div>
      </div>
    </div>


    <!-- ── QUESTS ───────────────────────────── -->
    <div class="sec" id="sec-quests" style="display:none">
      <div class="sec-title" style="cursor:pointer" onclick="toggleCollapse('quests-body','quests-chevron')">🏆 Discord Quests<button class="collapse-btn" id="quests-chevron">▼</button></div>
      <div class="collapsible-body" id="quests-body">
        <div class="quests-summary" id="quests-summary-el"></div>
        <div class="quests-list" id="quests-el"></div>
      </div>
    </div>


    <!-- ── NITRO HISTORY ─────────────────────── -->
    <div class="sec" id="sec-nitro" style="display:none">
      <div class="sec-title" style="cursor:pointer" onclick="toggleCollapse('nitro-body','nitro-chevron')">💎 Nitro History<button class="collapse-btn" id="nitro-chevron">▼</button></div>
      <div class="collapsible-body" id="nitro-body">
        <div class="nitro-timeline" id="nitro-el"></div>
      </div>
    </div>

    <!-- ── DATA REQUEST HISTORY ──────────────── -->
    <div class="sec" id="sec-harvest" style="display:none">
      <div class="sec-title" style="cursor:pointer" onclick="toggleCollapse('harvest-body','harvest-chevron')">📋 Data Request History<button class="collapse-btn" id="harvest-chevron">▼</button></div>
      <div class="collapsible-body" id="harvest-body">
        <div id="harvest-summary-el" style="margin-bottom:10px"></div>
        <div class="harvest-timeline" id="harvest-el"></div>
      </div>
    </div>

    <!-- ── AD PROFILE ───────────────────────── -->
    <div class="sec" id="sec-adprofile" style="display:none">
      <div class="sec-title" style="cursor:pointer" onclick="toggleCollapse('adprofile-body','adprofile-chevron')">🎯 Ad Profile<button class="collapse-btn" id="adprofile-chevron">▼</button></div>
      <div class="collapsible-body" id="adprofile-body">
        <div id="adprofile-el"></div>
      </div>
    </div>

    <!-- ── SUPPORT TICKETS ──────────────────── -->
    <div class="sec" id="sec-tickets" style="display:none">
      <div class="sec-title" style="cursor:pointer" onclick="toggleCollapse('tickets-body','tickets-chevron')">🎫 Support Tickets<button class="collapse-btn" id="tickets-chevron">▼</button></div>
      <div class="collapsible-body" id="tickets-body">
        <div id="tickets-summary-el" style="margin-bottom:10px"></div>
        <div id="tickets-el"></div>
      </div>
    </div>

  </div>

  <!-- SERVER DETAIL MODAL -->
  <div id="srv-detail-modal" style="display:none">
    <div class="srvd-panel">
      <div class="srvd-header">
        <div class="srvd-icon-wrap" id="srvd-icon-el"></div>
        <div class="srvd-info">
          <div class="srvd-name" id="srvd-name-el"></div>
          <div class="srvd-meta" id="srvd-meta-el"></div>
        </div>
        <button class="srvd-close" onclick="closeSrvDetail()">✕</button>
      </div>
      <div class="srvd-body">
        <!-- Channels subsection -->
        <div id="srvd-ch-wrap">
          <div class="srvd-sub-title" style="cursor:pointer" onclick="toggleCollapse('srvd-ch-body','srvd-ch-chev')"># Channels<button class="collapse-btn open" id="srvd-ch-chev">▼</button></div>
          <div class="collapsible-body open" id="srvd-ch-body">
            <div id="srvd-ch-el"></div>
          </div>
        </div>
        <!-- Webhooks subsection -->
        <div id="srvd-wh-wrap" style="display:none;margin-top:14px">
          <div class="srvd-sub-title" style="cursor:pointer" onclick="toggleCollapse('srvd-wh-body','srvd-wh-chev')">🔗 Webhooks<button class="collapse-btn open" id="srvd-wh-chev">▼</button></div>
          <div class="collapsible-body open" id="srvd-wh-body">
            <div id="srvd-wh-el"></div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- CHANNEL HEADER -->
  <div id="ch-hdr" style="display:none">
    <span class="hdr-ico" id="hdr-ico-el"></span>
    <span class="hdr-name" id="hdr-name-el"></span>
    <span class="hdr-sep"  id="hdr-sep-el"></span>
    <span class="hdr-srv"  id="hdr-srv-el"></span>
    
    <!-- Central Group -->
    <div id="hdr-center-group" style="position:absolute; left:50%; transform:translateX(-50%); display:flex; align-items:center; gap:8px">
      <span class="hdr-cnt"  id="hdr-cnt-el"></span>
      <button class="hdr-cnt" id="hdr-dr-btn" title="Επιλογή χρονικής περιόδου" data-i18n-title="datepicker-btn" onclick="toggleDateRangePicker()" tabindex="0" style="cursor:pointer">📅</button>
    </div>

    <button class="hdr-cnt" id="hdr-srch-btn" title="Αναζήτηση στα μηνύματα (S)" data-i18n-title="search-btn" onclick="openMsgSearch()" tabindex="0" style="cursor:pointer">🔍</button>
    <button class="hdr-cnt" id="hdr-media-btn" title="Media & Files" onclick="toggleMediaPanel()" tabindex="0" style="cursor:pointer;margin-left:6px">🖼️</button>

    <!-- SEARCH BAR — expands horizontally inside header -->
    <div id="msg-search-bar">
      <input id="msg-srch" placeholder="Αναζήτηση..." data-i18n-ph="search-msgs" autocomplete="off" tabindex="0">
      <span id="msg-srch-count"></span>
      <div id="msg-srch-nav">
        <button class="srch-nav-btn" onclick="srchNav(-1)" title="Προηγούμενο" tabindex="0">↑</button>
        <button class="srch-nav-btn" onclick="srchNav(+1)" title="Επόμενο" tabindex="0">↓</button>
      </div>
      <button class="srch-close-btn" onclick="closeMsgSearch()" title="Esc" tabindex="0">✕</button>
    </div>
  </div>

  <!-- MEDIA PANEL -->
  <div id="media-panel">
    <div class="mp-tabs">
      <div class="mp-tab active" data-mp="images" onclick="mpSwitchTab(this,'images')" data-i18n="mp-images">🖼️ Images</div>
      <div class="mp-tab" data-mp="videos" onclick="mpSwitchTab(this,'videos')" data-i18n="mp-videos">🎥 Videos</div>
      <div class="mp-tab" data-mp="links"  onclick="mpSwitchTab(this,'links')"  data-i18n="mp-links">🔗 Links</div>
      <div class="mp-tab" data-mp="files"  onclick="mpSwitchTab(this,'files')"  data-i18n="mp-files">📎 Files</div>
    </div>
    <div class="mp-body" id="mp-body"></div>
  </div>

  <!-- DATE RANGE PICKER (CUSTOM) -->
  <div id="date-range-picker">
    <!-- Top bar: field displays + actions -->
    <div class="drp-bar">
      <div class="drp-field" id="drp-field-start" onclick="drpFocusField('start')">
        <span class="drp-field-ico">📅</span>
        <span class="drp-field-val empty" id="drp-val-start" data-i18n-ph-el="Από..." data-i18n-ph-en="From...">From...</span>
      </div>
      <span class="drp-sep">→</span>
      <div class="drp-field" id="drp-field-end" onclick="drpFocusField('end')">
        <span class="drp-field-ico">📅</span>
        <span class="drp-field-val empty" id="drp-val-end" data-i18n-ph-el="Έως..." data-i18n-ph-en="To...">To...</span>
      </div>
      <div class="drp-bar-actions">
        <button class="drp-clear" onclick="clearDateRange()" data-i18n="dr-clear">Clear</button>
        <button class="drp-apply" onclick="applyDateRange()" data-i18n="dr-apply">✓ Apply</button>
      </div>
    </div>
    <!-- Two calendars side by side -->
    <div class="drp-cals">
      <div class="drp-cal" id="drp-cal-left"></div>
      <div class="drp-cal" id="drp-cal-right"></div>
    </div>
    <!-- Footer: shortcuts -->
    <div class="drp-footer">
      <span class="drp-hint" id="drp-hint" data-i18n-el="Επιλέξτε αρχική ημερομηνία" data-i18n-en="Select start date">Select start date</span>
      <div class="drp-shortcut-row">
        <button class="drp-shortcut" onclick="drpShortcut(7)"  data-i18n-el="Τελ. 7 μέρες"  data-i18n-en="Last 7 days">Last 7 days</button>
        <button class="drp-shortcut" onclick="drpShortcut(30)" data-i18n-el="Τελ. 30 μέρες" data-i18n-en="Last 30 days">Last 30 days</button>
        <button class="drp-shortcut" onclick="drpShortcut(90)" data-i18n-el="Τελ. 90 μέρες" data-i18n-en="Last 90 days">Last 90 days</button>
        <button class="drp-shortcut" onclick="drpShortcutYear()" data-i18n-el="Φέτος" data-i18n-en="This year">This year</button>
      </div>
    </div>
  </div>

  <!-- MESSAGES -->
  <div id="msgs" style="display:none"></div>
  <div id="load-area" style="display:none"></div>

  <!-- NAV AREA with progress strip -->
  <div id="nav-area" style="display:none">
    <div id="nav-progress">
      <div id="nav-progress-bar"><div id="nav-progress-fill"></div></div>
      <div id="nav-progress-lbl"></div>
    </div>
    <div id="nav-buttons"></div>
  </div>
</div>

<!-- CUSTOM CONTEXT MENU -->
<div id="ctx-menu">
  <div class="ctx-item" id="ctx-copy-id" onclick="ctxCopyId()"><span class="ctx-ico">🔑</span><span data-i18n="ctx-copy-id">Copy ID</span></div>
  <div class="ctx-item" id="ctx-copy-name" onclick="ctxCopyName()"><span class="ctx-ico">📋</span><span data-i18n="ctx-copy-name">Copy Name</span></div>
</div>

<!-- LIGHTBOX -->
<div id="lb" onclick="closeLB()">
  <button id="lb-close" onclick="closeLB()" data-i18n="lb-close-btn">✕  Close</button>
  <img id="lb-img" src="" alt="">
  <video id="lb-vid" controls style="display:none;max-width:90vw;max-height:85vh;border-radius:8px"></video>
</div>

</div>
<script>
// ── DATA ───────────────────────────────────────────────────
const USER      = {jd(JS["USER"])};
const SERVERS   = {jd(JS["SERVERS"])};
const CHANNELS  = {jd(JS["CHANNELS"])};
const CH_BY_ID  = Object.fromEntries(CHANNELS.map(c => [c.id, c]));
// Lazy message loader — reads per-channel <script type="application/json"> tags on demand
const _MSG_CACHE = {{}};
function getMsgs(id) {{
  if (!_MSG_CACHE[id]) {{
    const el = document.getElementById('ch-msgs-' + id);
    // Don't cache a miss: the data tags come after this script, so an early
    // call would otherwise pin an empty list for the whole session.
    if (!el) return [];
    _MSG_CACHE[id] = JSON.parse(el.textContent);
  }}
  return _MSG_CACHE[id];
}}
const STATS     = {jd(JS["STATS"])};
const SRV_COLORS= {jd(JS["SRV_COLORS"])};
const HAS_AV    = {has_av_js};
const CONNECTIONS  = {jd(JS["CONNECTIONS"])};
const FRIENDS      = {jd(JS["FRIENDS"])};
const NOTES        = {jd(JS["NOTES"])};
const QUESTS       = {jd(JS["QUESTS"])};
const NITRO_HISTORY= {jd(JS["NITRO_HISTORY"])};
const PAYMENTS     = {jd(JS["PAYMENTS"])};
const ORBS_BALANCE = {jd(JS["ORBS_BALANCE"])};
const USER_MAP      = {jd(JS["USER_MAP"])};
const SERVER_ICONS    = {jd(JS["SERVER_ICONS"])};
const SERVER_CHANNELS = {jd(JS["SERVER_CHANNELS"])};
const SERVER_WEBHOOKS = {jd(JS["SERVER_WEBHOOKS"])};
const HARVEST_HISTORY = {jd(JS["HARVEST_HISTORY"])};
const AD_TRAITS       = {jd(JS["AD_TRAITS"])};
const SUPPORT_TICKETS = {jd(JS["SUPPORT_TICKETS"])};
const DEV_APPS        = {jd(JS["DEV_APPS"])};
const CHECKPOINT      = {jd(JS["CHECKPOINT"])};
const HEATMAP         = {jd(JS["HEATMAP"])};
const ON_THIS_DAY     = {jd(JS["ON_THIS_DAY"])};
const MILESTONES      = {jd(JS["MILESTONES"])};
const PEOPLE          = {jd(JS["PEOPLE"])};
const EMOJI_IMG       = {jd(JS["EMOJI_IMG"])};
const GEN_TZ          = {jd(JS["GEN_TZ"])};
const GAMES           = {jd(JS["GAMES"])};
const SESSIONS        = {jd(JS["SESSIONS"])};
const POKER           = {jd(JS["POKER"])};
const TENOR_THUMBS    = {jd(_TENOR_THUMB_CACHE)};
let PER_PAGE  = 250;

// ── SVG ICONS ──────────────────────────────────────────────
const SVG_PLAY = `<svg width="20" height="20" viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M6.5 4.2L16.5 10L6.5 15.8V4.2Z" fill="white" stroke="white" stroke-width="0.5" stroke-linejoin="round"/></svg>`;
const SVG_PAUSE = `<svg width="20" height="20" viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg"><rect x="4.5" y="3" width="4" height="14" rx="1.5" fill="white"/><rect x="11.5" y="3" width="4" height="14" rx="1.5" fill="white"/></svg>`;
const SVG_TENOR_PLAY = `<svg width="56" height="28" viewBox="0 0 56 28" fill="none" xmlns="http://www.w3.org/2000/svg"><rect width="56" height="28" rx="6" fill="rgba(0,0,0,0.70)"/><rect x="0.5" y="0.5" width="55" height="27" rx="5.5" stroke="rgba(255,255,255,0.28)"/><text x="28" y="20" font-size="15" font-weight="800" fill="white" text-anchor="middle" font-family="Arial,sans-serif" letter-spacing="1">GIF</text></svg>`;
const SVG_GIF_PLAY = `<svg width="48" height="48" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg"><circle cx="24" cy="24" r="23" fill="rgba(0,0,0,0.45)" stroke="rgba(255,255,255,0.25)" stroke-width="1.2"/><path d="M18 14L36 24L18 34V14Z" fill="white" stroke="white" stroke-width="0.3" stroke-linejoin="round"/><text x="24" y="40" font-size="10" font-weight="bold" fill="rgba(255,255,255,0.8)" text-anchor="middle">GIF</text></svg>`;

let curCh=null, curPage=1, filt='ALL', railSrv=null, isLoadingMsgs=false, allMsgsLoaded=false;
let dateRange = {{ start: null, end: null }};

// ── COLORS ─────────────────────────────────────────────────
function hslTile(h)  {{ return `hsl(${{h}},38%,32%)`; }}   // avatar / icon background
function hslSolid(h) {{ return `hsl(${{h}},55%,60%)`; }}   // ink on dark (bars)
function _loc() {{ return LANG === 'el' ? 'el-GR' : 'en-GB'; }}

function srvColor(name) {{
  const h = SRV_COLORS[name];
  if (h !== undefined) return h;
  let v=0; for(let c of name) v=(v*31+c.charCodeAt(0))&0xffff;
  return v%360;
}}

// ── INIT ───────────────────────────────────────────────────
function init() {{
  const gname = USER.global_name || USER.username || 'Unknown';

  // User panel
  document.getElementById('u-name-el').textContent = gname;
  document.getElementById('u-tag-el').textContent  = '@'+USER.username;

  // Hero
  document.getElementById('hero-name-el').textContent = gname;
  document.getElementById('hero-user-el').textContent  = '@'+USER.username + (USER.email ? '  ·  '+USER.email : '');
  if (!HAS_AV) {{
    document.getElementById('hero-av-el').textContent = ini(gname);
    document.getElementById('u-av').textContent       = ini(gname);
  }}

  // ── Hero badges ──
  buildHeroBadges();

  // ── Stat cards (single row) ──
  const sr = document.getElementById('stats-row-el');
  const voice = STATS.voice || 0;
  const totalWords = STATS.total_words || STATS.words.reduce((s,[,c])=>s+c,0);
  const statDefs = [
    [STATS.total,       'Μηνύματα',        'Messages'],
    [CHANNELS.length,   'Κανάλια',         'Channels'],
    [STATS.servers,     'Servers',         'Servers'],
    [voice,             'Συνδέσεις voice', 'Voice sessions'],
    [totalWords,        'Λέξεις',          'Words'],
    [STATS.att_images,  'Εικόνες',         'Images'],
    [STATS.att_videos,  'Βίντεο',          'Videos'],
    [STATS.att_files,   'Αρχεία',          'Files'],
  ];
  statDefs.forEach(([n,grLbl,enLbl]) => {{
    const d=document.createElement('div');
    d.className='stat-card';
    // Render the label in the current language immediately (applyI18n will keep it in sync)
    const lbl = LANG === 'el' ? grLbl : enLbl;
    const v = Number(n) || 0;
    d.innerHTML=`<div class="stat-card-body"><div class="stat-card-num" data-count="${{v}}">${{v.toLocaleString(_loc())}}</div><div class="stat-card-lbl" data-gr="${{grLbl}}" data-en="${{enLbl}}">${{lbl}}</div></div>`;
    sr.appendChild(d);
  }});

  // ── First message date — a hero badge only when the Milestones timeline
  //    (ui/checkpoint.js) is not there to show it with the quote and a link ──
  if (STATS.first_ts && !(document.getElementById('cp-sec-miles') && typeof MILESTONES !== 'undefined' && (MILESTONES || []).length)) {{
    const el = document.getElementById('hero-badges-el');
    const b = document.createElement('div');
    b.className = 'hbadge hb-date';
    b.innerHTML = `<span class="badge-icon">🌱</span><span class="badge-text"><span class="badge-label" data-i18n="badge-firstmsg">First message</span><span class="badge-value">${{fmtDate(STATS.first_ts.slice(0,10))}}</span></span>`;
    el.appendChild(b);
  }}

  // Top servers / DMs
  buildTopServers();
  buildTopDMs();
  buildRail();
  renderChs(CHANNELS);

  // Search
  document.getElementById('srch').addEventListener('input', e => applyFilters(e.target.value));

  // Build emoji + word cloud immediately (DOM-based, no canvas needed)
  buildEmojiRow();
  buildWordCloud();

  // Chart
  setTimeout(() => {{ drawActivity(); }}, 50);

  // Κάνε το DM button default κατά το άνοιγμα
  setTimeout(() => {{
    const dmBtn = document.querySelectorAll('.filt-btn')[0];
    if (dmBtn && !railSrv) {{
      setFilt(dmBtn, 'DM');
    }}
  }}, 100);

  // ── Extra sections (new data) ──
  buildExtraSections();

  // Apply language translations to all dynamic elements built above
  // (stat-row labels, hero-badges, activity-title, lb-close, etc.)
  applyI18n();
}}

// ── HERO BADGES ────────────────────────────────────────────
function buildHeroBadges() {{
  const el = document.getElementById('hero-badges-el');
  
  function makeBadge(cls, icon, label, i18nKey, value) {{
    const b = document.createElement('div');
    b.className = 'hbadge ' + cls;
    if (value !== undefined) {{
      b.innerHTML = `<span class="badge-icon">${{icon}}</span><span class="badge-text"><span class="badge-label"${{i18nKey?' data-i18n="'+i18nKey+'"':''}}>${{label}}</span><span class="badge-value">${{value}}</span></span>`;
    }} else {{
      b.innerHTML = `<span class="badge-icon">${{icon}}</span><span class="badge-label" style="opacity:1"${{i18nKey?' data-i18n="'+i18nKey+'"':''}}>${{label}}</span>`;
    }}
    return b;
  }}

  // Nitro
  if (USER.premium_until && USER.premium_until !== '') {{
    const until = USER.premium_until.split('T')[0];
    const [y,m,d] = until.split('-');
    el.appendChild(makeBadge('hb-nitro hb-i18n','⚡','Nitro expires','nitro-lbl',`${{d}}/${{m}}/${{y}}`));
  }}
  
  // Mobile
  if (USER.has_mobile) {{
    el.appendChild(makeBadge('hb-mobile hb-i18n','📱','Mobile','mobile-lbl'));
  }}
  
  // Phone Verified
  if (USER.has_phone) {{
    el.appendChild(makeBadge('hb-phone hb-i18n','✅','Phone Verified','phone-lbl'));
  }}
  
  // Discord join date
  if (USER.created_at) {{
    const created = USER.created_at.split('T')[0];
    const [y,m,d] = created.split('-');
    const MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
    el.appendChild(makeBadge('hb-discord hb-i18n','🎂','Member since','discord-lbl',`${{d}} ${{MONTHS[parseInt(m)-1]}} ${{y}}`));
  }}
  
  // HypeSquad
  USER.badges.forEach(badgeName => {{
    if (badgeName.includes('HypeSquad')) {{
      el.appendChild(makeBadge('hb-hype hb-i18n','💡','HypeSquad Brilliance','hype-lbl'));
    }}
  }});
}}

// ── TOP SERVERS ────────────────────────────────────────────
// Build a server-name → guild_id lookup (used by both buildTopServers and buildRail)
function _srvNameToSid() {{
  const m = {{}};
  Object.entries(SERVERS).forEach(([sid, name]) => {{ m[name] = sid; }});
  return m;
}}

function buildTopServers() {{
  const g = document.getElementById('srv-grid-el');
  const maxV = STATS.top_servers[0]?.[1] || 1;
  const left  = document.createElement('div');
  const right = document.createElement('div');
  left.className = right.className = 'srv-col';

  const nameToSid = _srvNameToSid();

  STATS.top_servers.forEach(([name,cnt], i) => {{
    const h       = srvColor(name);
    const abbr    = name.replace(/[^a-zA-ZΑ-Ωα-ω0-9 ]/g,'').trim();
    const ini2    = abbr.split(' ').map(w=>w[0]||'').join('').toUpperCase().slice(0,2) || '?';
    const sid     = nameToSid[name] || '';
    const iconUrl = sid ? SERVER_ICONS[sid] : null;

    const d = document.createElement('div');
    d.className = 'srv-card';

    // Icon: real image if available, else colored letter abbreviation
    const icoHtml = iconUrl
      ? `<div class="srv-card-ico" style="background:${{hslTile(h)}};padding:0;overflow:hidden">
           <img src="${{iconUrl}}" style="width:46px;height:46px;object-fit:cover;border-radius:var(--r2);display:block" loading="lazy">
         </div>`
      : `<div class="srv-card-ico" style="background:${{hslTile(h)}}">${{ini2}}</div>`;

    d.innerHTML = `
      ${{icoHtml}}
      <div class="srv-card-info">
        <div class="srv-card-name">${{esc(name)}}</div>
        <div class="srv-card-msgs" data-cnt="${{cnt}}">${{fmt(cnt)}} ${{LANG==='el'?'μηνύματα':'messages'}}</div>
        <div class="srv-card-bar"><div class="srv-card-bar-fill" style="width:${{Math.round(cnt/maxV*100)}}%;background:${{hslSolid(h)}}"></div></div>
      </div>`;
    d.onclick = () => filterSrv(name);
    (i < 4 ? left : right).appendChild(d);
  }});
  g.appendChild(left);
  g.appendChild(right);
}}

// ── TOP DMs ────────────────────────────────────────────────
function buildTopDMs() {{
  const dl   = document.getElementById('dm-list-el');
  const maxV = STATS.top_dms[0]?.[1] || 1;
  const ranks= ['🥇','🥈','🥉','4','5','6','7','8','9','10'];
  const left  = document.createElement('div');
  const right = document.createElement('div');
  left.className = right.className = 'dm-col';

  STATS.top_dms.forEach(([name,cnt,id], i) => {{
    const d = document.createElement('div');
    d.className='dm-row';
    if (id) d.dataset.id = id;
    d.innerHTML=`
      <div class="dm-rank">${{ranks[i]||i+1}}</div>
      <div class="dm-av" style="background:hsl(${{_authorHue(name)}},55%,38%)">${{ini(name)}}</div>
      <div class="dm-info">
        <div class="dm-name">${{esc(name)}}</div>
        <div class="dm-msgs" data-cnt="${{cnt}}">${{fmt(cnt)}} ${{LANG==='el'?'μηνύματα':'messages'}}</div>
        <div class="dm-bar-wrap"><div class="dm-bar" style="width:${{Math.round(cnt/maxV*100)}}%"></div></div>
      </div>`;
    d.onclick = () => {{
      const ch = CHANNELS.find(c=>c.id===id);
      if (ch) openCh(ch);
    }};
    (i < 5 ? left : right).appendChild(d);
  }});
  dl.appendChild(left);
  dl.appendChild(right);
}}

// ── EMOJI ROW ──────────────────────────────────────────────
function buildEmojiRow() {{
  const el = document.getElementById('emoji-row-el');
  if (!el || !STATS.emoji || !STATS.emoji.length) {{
    el && (el.parentElement.style.display='none'); return;
  }}
  STATS.emoji.forEach(([em, cnt]) => {{
    const d = document.createElement('div');
    d.className = 'emoji-item';
    // Custom server emoji arrive as <:name:id> / <a:name:id> → render the CDN image
    const ce = /^<(a?):(\\w+):(\\d+)>$/.exec(em);
    const label = ce ? ':' + ce[2] + ':' : em;
    d.title = `${{label}} — ${{cnt.toLocaleString(LANG==='el'?'el-GR':'en-GB')}} ${{LANG==='el'?'φορές':'times'}}`;
    const glyph = ce
      ? `<img class="custom-emoji" style="width:28px;height:28px" src="${{EMOJI_IMG[ce[3]] || `https://cdn.discordapp.com/emojis/${{ce[3]}}.${{ce[1]?'gif':'webp'}}?size=64&quality=lossless`}}" alt="${{esc(label)}}" loading="lazy" onerror="const s=document.createElement('span');s.className='emoji-alt';s.textContent=this.alt;this.replaceWith(s)">`
      : esc(em);
    d.innerHTML = `<div class="emoji-glyph">${{glyph}}</div><div class="emoji-cnt">${{fmt(cnt)}}</div>`;
    el.appendChild(d);
  }});
}}

// ── WORD CLOUD ─────────────────────────────────────────────
function buildWordCloud() {{
  const el = document.getElementById('wordcloud-el');
  if (!el || !STATS.words || !STATS.words.length) {{
    el && (el.parentElement.style.display='none'); return;
  }}
  const maxCnt = STATS.words[0][1] || 1;
  STATS.words.forEach(([word, cnt], i) => {{
    const ratio = Math.pow(cnt / maxCnt, 0.8);
    const span  = document.createElement('span');
    span.className = 'wc-word' + (i < 3 ? ' top' : ratio < 0.4 ? ' dim' : '');
    span.textContent = word;
    span.title = `${{word}}: ${{cnt.toLocaleString(_loc())}} ${{LANG==='el'?'φορές':'times'}}`;
    span.style.cssText = `font-size:${{Math.round(13 + ratio * 19)}}px;font-weight:${{(4 + Math.round(ratio * 3)) * 100}}`;
    el.appendChild(span);
  }});
}}

// ── TOP TAB SWITCH (Servers / DMs) ─────────────────────────
function switchTopTab(tab) {{
  const isServers = tab === 'servers';
  document.getElementById('panel-servers').style.display = isServers ? '' : 'none';
  document.getElementById('panel-dms').style.display     = isServers ? 'none' : '';
  document.getElementById('tab-servers').classList.toggle('on', isServers);
  document.getElementById('tab-dms').classList.toggle('on', !isServers);
}}

// ── RAIL ───────────────────────────────────────────────────
function buildRail() {{
  const rail = document.getElementById('rail-srvs');
  
  // Υπολογισμός μηνυμάτων ανά server
  const srvMsgCount = new Map();
  CHANNELS.forEach(ch => {{
    if (ch.server && ch.server !== 'DM') {{
      srvMsgCount.set(ch.server, (srvMsgCount.get(ch.server) || 0) + ch.count);
    }}
  }});
  
  // Δημιουργία λίστας servers που έχουν μηνύματα, ταξινομημένη φθίνουσα
  const serversWithMsgs = [];
  Object.entries(SERVERS).forEach(([sid, name]) => {{
    const count = srvMsgCount.get(name) || 0;
    if (count > 0) {{
      serversWithMsgs.push({{ sid, name, count }});
    }}
  }});

  // Ταξινόμηση βάσει μηνυμάτων (φθίνουσα)
  serversWithMsgs.sort((a, b) => b.count - a.count);

  // Δημιουργία rail icons
  serversWithMsgs.forEach(({{ sid, name, count }}) => {{
    const h    = srvColor(name);
    const abbr = name.replace(/[^a-zA-ZΑ-Ωα-ω0-9 ]/g,'').trim();
    const ini2 = abbr.split(' ').map(w=>w[0]||'').join('').toUpperCase().slice(0,2)||'?';

    // wrap: pill lives here (outside overflow:hidden) to prevent shadow flicker
    const wrap = document.createElement('div');
    wrap.className = 'rail-wrap';

    const pill = document.createElement('div');
    pill.className = 'rail-pill';
    wrap.appendChild(pill);

    const el   = document.createElement('div');
    el.className = 'rail-icon';
    el.setAttribute('data-tip', `${{name}} (${{fmt(count)}} ${{LANG==='el'?'μηνύματα':'messages'}})`);
    el.setAttribute('data-cnt', count);
    el.setAttribute('data-name', name);
    el.setAttribute('data-sid', sid);
    el.style.cssText = `--srv-color:hsl(${{h}},60%,42%);background:var(--bg3);color:var(--text2);font-size:14px`;
    // Show server icon if available, else text abbreviation
    if (SERVER_ICONS[sid]) {{
      el.innerHTML = `<img src="${{SERVER_ICONS[sid]}}" style="width:40px;height:40px;border-radius:50%;object-fit:cover;position:absolute;left:50%;top:50%;transform:translate(-50%,-50%)" alt="">`;
    }} else {{
      el.innerHTML = ini2;
    }}
    el.onclick = (e) => {{
      if (e.ctrlKey || e.metaKey) {{
        // Ctrl+click → open server detail modal
        openSrvDetail(sid, name);
      }} else {{
        filterSrv(name); activateRail(el);
      }}
    }};
    wrap.appendChild(el);
    rail.appendChild(wrap);
  }});
}}

function activateRail(el) {{
  // active class goes on rail-wrap (controls pill height) AND rail-icon (controls styles)
  document.querySelectorAll('.rail-icon').forEach(r => {{
    r.classList.remove('active');
    if (r.parentElement && r.parentElement.classList.contains('rail-wrap')) {{
      r.parentElement.classList.remove('active');
    }}
  }});
  document.querySelectorAll('#rail-home-wrap').forEach(r=>r.classList.remove('active'));
  if (el) {{
    el.classList.add('active');
    if (el.parentElement && el.parentElement.classList.contains('rail-wrap')) {{
      el.parentElement.classList.add('active');
    }}
  }}
}}

// ── FILTERS ────────────────────────────────────────────────
function setFilt(btn, mode) {{
  filt=mode;
  document.querySelectorAll('.filt-btn').forEach(b=>b.classList.remove('on'));
  btn.classList.add('on');
  applyFilters(document.getElementById('srch').value);
}}

function filterSrv(name) {{
  railSrv=name;

  // Κάνε το Server button active (index 2: DM=0, Friends=1, Server=2)
  const serverBtn = document.querySelectorAll('.filt-btn')[2];
  setFilt(serverBtn, 'SERVER');
  
  // Sync rail icon
  const railIcon = document.querySelector(`.rail-icon[data-name="${{name}}"]`);
  activateRail(railIcon);

  closeMediaPanel();
  applyFilters(document.getElementById('srch').value);
}}

function showHome(el) {{
  // Κάνε το DM button default πατημένο
  const dmBtn = document.querySelectorAll('.filt-btn')[0];
  setFilt(dmBtn, 'DM');

  // Prevent flicker: skip re-activation if already active
  if (!el || !el.classList.contains('active')) {{
    activateRail(el);
    // also activate the wrap for pill
    const homeWrap = document.getElementById('rail-home-wrap');
    if (homeWrap) homeWrap.classList.add('active');
  }}
  railSrv=null;
  applyFilters(document.getElementById('srch').value);
  document.getElementById('home').style.display   ='flex';
  document.getElementById('ch-hdr').style.display ='none';
  document.getElementById('msgs').style.display   ='none';
  document.getElementById('load-area').style.display='none';
  // Close date range picker if open
  document.getElementById('date-range-picker').classList.remove('visible');
  closeMediaPanel();
  // hide nav buttons on home screen
  const _nb = document.getElementById('nav-buttons');
  if (_nb) _nb.style.visibility = 'hidden';
  const _bla = document.getElementById('btm-load-all-btn');
  if (_bla) _bla.style.display = 'none';
  curCh=null;
  document.querySelectorAll('.ch-item').forEach(c=>c.classList.remove('sel'));
}}

function applyFilters(q) {{
  q=q.toLowerCase().trim();

  if (filt === 'FRIENDS') {{
    renderFriendsChs(q);
    return;
  }}

  let list=CHANNELS;
  if (filt!=='ALL')  list=list.filter(c=>c.type===filt);
  if (railSrv)       list=list.filter(c=>c.server===railSrv);
  if (q) list=list.filter(c=>c.name.toLowerCase().includes(q)||c.server.toLowerCase().includes(q));
  renderChs(list);
}}

// Match friends to DM channels, sorted by message count
function renderFriendsChs(q) {{
  const el = document.getElementById('ch-list');
  el.innerHTML = '';
  if (!FRIENDS || !FRIENDS.friends || !FRIENDS.friends.length) {{
    el.innerHTML = '<div class="ch-section" style="color:var(--muted);padding:12px">No friends data</div>';
    return;
  }}
  // Build DM channel lookup: clean name (no #discriminator) → channel obj
  const dmLookup = {{}}, dmByPeer = {{}};
  CHANNELS.filter(c => c.type === 'DM' && !c.group).forEach(ch => {{
    const clean = ch.name.replace(/#\\d+$/, '').toLowerCase().trim();
    dmLookup[clean] = ch;
    if (ch.peer) dmByPeer[ch.peer] = ch;
  }});

  // Match each friend to their DM channel (by user id when channel.json had it)
  let matched = [];
  FRIENDS.friends.forEach(f => {{
    const uname = (f.username || '').toLowerCase();
    const gname = (f.name || '').toLowerCase();
    const ch = (f.id && dmByPeer[f.id]) || dmLookup[uname] || dmLookup[gname];
    if (ch) {{
      matched.push({{ friend: f, ch: ch }});
    }}
  }});

  // Sort by message count descending
  matched.sort((a, b) => b.ch.count - a.ch.count);

  // Apply search filter
  if (q) {{
    matched = matched.filter(m =>
      m.friend.name.toLowerCase().includes(q) ||
      m.friend.username.toLowerCase().includes(q) ||
      m.ch.name.toLowerCase().includes(q)
    );
  }}

  el.innerHTML = `<div class="ch-section">👥 ${{LANG==='el'?'Φίλοι':'Friends'}} (${{matched.length}})</div>`;
  matched.forEach(m => el.appendChild(makeChItem(m.ch)));
}}

// ── CHANNEL LIST ───────────────────────────────────────────
function renderChs(list) {{
  const el = document.getElementById('ch-list');
  el.innerHTML = '';
  // Section headers
  const dms  = list.filter(c=>c.type==='DM');
  const srvs = list.filter(c=>c.type==='SERVER');

  if ((filt==='ALL'||filt==='DM') && dms.length) {{
    el.innerHTML += `<div class="ch-section">👤 DMs (${{dms.length}})</div>`;
    dms.forEach(ch => el.appendChild(makeChItem(ch)));
  }}
  if ((filt==='ALL'||filt==='SERVER') && srvs.length) {{
    el.innerHTML += `<div class="ch-section"># Servers (${{srvs.length}})</div>`;
    srvs.forEach(ch => el.appendChild(makeChItem(ch)));
  }}
}}

function makeChItem(ch) {{
  const row = document.createElement('div');
  row.className = 'ch-item'+(curCh?.id===ch.id?' sel':'');
  row.dataset.id = ch.id;

  const isDM = ch.type==='DM';
  let avHtml, subHtml;
  if (isDM && ch.group) {{
    const h=(ch.name.split('').reduce((a,c)=>a+c.charCodeAt(0),0)*37)%360;
    avHtml=`<div class="ch-av" style="background:${{hslTile(h)}}">👥</div>`;
    const n = (ch.members||[]).length + 1;
    subHtml = `<div class="ch-sub">${{n}} ${{LANG==='el'?'μέλη':'members'}}</div>`;
  }} else if (isDM) {{
    const h=(ch.name.split('').reduce((a,c)=>a+c.charCodeAt(0),0)*37)%360;
    avHtml=`<div class="ch-av" style="background:${{hslTile(h)}}">${{ini(ch.name)}}</div>`;
    subHtml = '';
  }} else {{
    const h=srvColor(ch.server||ch.name);
    avHtml=`<div class="ch-av" style="background:${{hslTile(h)}}">#</div>`;
    subHtml = `<div class="ch-sub">${{esc(ch.server||'')}}</div>`;
  }}

  row.innerHTML = `
    ${{avHtml}}
    <div class="ch-body">
      <div class="ch-name">${{esc(ch.name)}}</div>
      ${{subHtml}}
    </div>
    <div class="ch-badge">${{fmt(ch.count)}}</div>`;
  row.onclick = () => openCh(ch);
  return row;
}}

// ── OPEN CHANNEL ───────────────────────────────────────────
function openCh(ch) {{
  curCh=ch; curPage=1; allMsgsLoaded=false;
  _mpCacheKey = null; _mpCacheData = null; // invalidate media cache
  dateRange = {{ start: null, end: null }};
  _drp.selStart = null; _drp.selEnd = null; _drp.focus = 'start';
  // Close date picker and media panel if open
  document.getElementById('date-range-picker').classList.remove('visible');
  closeMediaPanel();
  document.querySelectorAll('.ch-item').forEach(r=>r.classList.toggle('sel',r.dataset.id===ch.id));
  document.getElementById('home').style.display    ='none';
  document.getElementById('ch-hdr').style.display  ='flex';
  document.getElementById('msgs').style.display    ='flex';
  document.getElementById('load-area').style.display='block';

  document.getElementById('hdr-ico-el').textContent  = ch.group ? '👥' : ch.type==='DM' ? '👤' : '#';
  document.getElementById('hdr-name-el').textContent = ch.name;
  document.getElementById('hdr-sep-el').textContent  = ch.server ? ' · ' : '';
  document.getElementById('hdr-srv-el').textContent  = ch.server||'';
  document.getElementById('hdr-cnt-el').textContent  = ch.count.toLocaleString(_loc())+(LANG==='el'?' μηνύματα':' messages');
  
  // Deactivate Home icon if navigating to a channel
  if (ch.type === 'DM') {{
    activateRail(null);
  }} else if (ch.server) {{
    const railIcon = document.querySelector(`.rail-icon[data-name="${{ch.server}}"]`);
    activateRail(railIcon);
  }}
  
  // Ορισμός min/max για custom date picker
  if (ch.first_ts && ch.last_ts) {{
    _drp.minDate = ch.first_ts.slice(0,10);
    _drp.maxDate = ch.last_ts.slice(0,10);
  }}
  
  document.getElementById('msgs').innerHTML = '';
  const area = document.getElementById('msgs');
  delete area.dataset.prevDate;
  delete area.dataset.prevTsMs;
  renderMsgs();

  // Set initial scroll position to bottom
  requestAnimationFrame(() => {{
    area.scrollTop = area.scrollHeight;
  }});
  if (window.CP && CP.onOpenCh) CP.onOpenCh(ch);
}} // ─────────────────────────────────
// ── CUSTOM DATE RANGE PICKER ────────────────────────────────
const MONTHS_GR = ['Ιανουάριος','Φεβρουάριος','Μάρτιος','Απρίλιος','Μάιος','Ιούνιος',
                   'Ιούλιος','Αύγουστος','Σεπτέμβριος','Οκτώβριος','Νοέμβριος','Δεκέμβριος'];
const MONTHS_EN = ['January','February','March','April','May','June',
                   'July','August','September','October','November','December'];
const WD_GR = ['Κυ','Δε','Τρ','Τε','Πε','Πα','Σα'];
const WD_EN = ['Su','Mo','Tu','We','Th','Fr','Sa'];

// Local-time date string helper — avoids toISOString() UTC offset bug
// (e.g. UTC+2 user at 23:30 would get "tomorrow" from toISOString)
function _localDateStr(d) {{
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${{y}}-${{m}}-${{day}}`;
}}

let _drp = {{
  selStart: null,   // 'YYYY-MM-DD' | null
  selEnd:   null,
  focus:    'start',  // which field is being filled
  leftYear: 0, leftMonth: 0,   // calendars' current view
  rightYear: 0, rightMonth: 0,
  hoverDay: null,
  minDate:  null,
  maxDate:  null,
}};

function _drpFmt(dateStr) {{
  if (!dateStr) return null;
  const [y,m,d] = dateStr.split('-');
  return `${{parseInt(d).toString().padStart(2,'0')}}/${{parseInt(m).toString().padStart(2,'0')}}/${{y}}`;
}}

function toggleDateRangePicker() {{
  const el = document.getElementById('date-range-picker');
  const isVis = el.classList.contains('visible');
  if (isVis) {{ el.classList.remove('visible'); return; }}
  // Init view to span the current channel's date range
  const now = new Date();
  let ry = now.getFullYear(), rm = now.getMonth();
  let ly = ry, lm = rm - 1;
  if (lm < 0) {{ lm = 11; ly--; }}
  // If channel has messages, seed from its range
  if (curCh) {{
    const msgs = getMsgs(curCh.id);
    if (msgs.length) {{
      // Messages are stored oldest → newest
      const first = msgs[0].ts.slice(0,7);
      const last  = msgs[msgs.length-1].ts.slice(0,7);
      _drp.minDate = msgs[0].ts.slice(0,10);
      _drp.maxDate = msgs[msgs.length-1].ts.slice(0,10);
      const [fy,fm] = last.split('-').map(Number);
      ry = fy; rm = fm-1;
      ly = rm-1 < 0 ? ry-1 : ry;
      lm = rm-1 < 0 ? 11 : rm-1;
    }}
  }}
  _drp.leftYear=ly; _drp.leftMonth=lm;
  _drp.rightYear=ry; _drp.rightMonth=rm;
  _drp.focus = _drp.selStart ? 'end' : 'start';
  _drpRender();
  el.classList.add('visible');
  _drpUpdateFocusUI();
}}

function drpFocusField(which) {{
  _drp.focus = which;
  _drpUpdateFocusUI();
}}

function _drpUpdateFocusUI() {{
  document.getElementById('drp-field-start').classList.toggle('focus', _drp.focus==='start');
  document.getElementById('drp-field-end').classList.toggle('focus', _drp.focus==='end');
  const hint = document.getElementById('drp-hint');
  if (hint) hint.textContent = _drp.focus==='start'
    ? (LANG==='el' ? 'Επιλέξτε αρχική ημερομηνία' : 'Select start date')
    : (LANG==='el' ? 'Επιλέξτε τελική ημερομηνία' : 'Select end date');
}}

function _drpRender() {{
  _drpRenderCal('left',  _drp.leftYear,  _drp.leftMonth);
  _drpRenderCal('right', _drp.rightYear, _drp.rightMonth);
  // update field labels
  const sv = document.getElementById('drp-val-start');
  const ev = document.getElementById('drp-val-end');
  if (_drp.selStart) {{ sv.textContent = _drpFmt(_drp.selStart); sv.classList.remove('empty'); }}
  else {{ sv.textContent = 'Από...'; sv.classList.add('empty'); }}
  if (_drp.selEnd) {{ ev.textContent = _drpFmt(_drp.selEnd); ev.classList.remove('empty'); }}
  else {{ ev.textContent = 'Έως...'; ev.classList.add('empty'); }}
}}

function _drpRenderCal(side, year, month) {{
  const el = document.getElementById('drp-cal-'+side);
  if (!el) return;
  const isLeft = side === 'left';
  const WD = LANG==='el' ? WD_GR : WD_EN;
  const MN = LANG==='el' ? MONTHS_GR : MONTHS_EN;
  const today = new Date(); today.setHours(0,0,0,0);
  const todayStr = _localDateStr(today);
  // Nav arrows: left cal has prev, right cal has next; between them, shared nav
  const showPrev = isLeft;
  const showNext = !isLeft;
  let html = `<div class="drp-cal-head">`;
  html += `<button class="drp-nav${{showPrev?'':' ghost'}}" onclick="_drpNav(-1)" title="Προηγούμενος">‹</button>`;
  html += `<span class="drp-cal-title">${{MN[month]}} ${{year}}</span>`;
  html += `<button class="drp-nav${{showNext?'':' ghost'}}" onclick="_drpNav(1)" title="Επόμενος">›</button>`;
  html += `</div>`;
  // Weekdays
  html += '<div class="drp-weekdays">';
  WD.forEach(w => html += `<div class="drp-wd">${{w}}</div>`);
  html += '</div>';
  // Days
  html += '<div class="drp-days">';
  const firstDay = new Date(year, month, 1).getDay();
  const daysInMonth = new Date(year, month+1, 0).getDate();
  const daysInPrev  = new Date(year, month, 0).getDate();
  // leading other-month
  for (let i=0;i<firstDay;i++) {{
    const d = daysInPrev - firstDay + 1 + i;
    html += `<div class="drp-day other-month">${{d}}</div>`;
  }}
  for (let d=1;d<=daysInMonth;d++) {{
    const dateStr = `${{year}}-${{String(month+1).padStart(2,'0')}}-${{String(d).padStart(2,'0')}}`;
    let cls = 'drp-day';
    if (dateStr === todayStr) cls += ' today';
    const isSS = dateStr === _drp.selStart;
    const isSE = dateStr === _drp.selEnd;
    const inRange = _drp.selStart && _drp.selEnd && dateStr > _drp.selStart && dateStr < _drp.selEnd;
    if (isSS) cls += ' sel-start' + (_drp.selEnd?' has-end':'');
    if (isSE) cls += ' sel-end' + (_drp.selStart?' has-start':'');
    if (inRange) {{
      cls += ' in-range';
      // Check row boundary
      const col = (new Date(year, month, d).getDay());
      if (col === 0) cls += ' range-row-start';
      if (col === 6) cls += ' range-row-end';
    }}
    // disabled?
    if (_drp.minDate && dateStr < _drp.minDate) cls += ' other-month';
    if (_drp.maxDate && dateStr > _drp.maxDate) cls += ' other-month';
    html += `<div class="${{cls}}" onclick="_drpSelectDay('${{dateStr}}')" title="${{dateStr}}">${{d}}</div>`;
  }}
  // trailing
  const total = firstDay + daysInMonth;
  const trailing = total % 7 === 0 ? 0 : 7 - (total % 7);
  for (let i=1;i<=trailing;i++) html += `<div class="drp-day other-month">${{i}}</div>`;
  html += '</div>';
  el.innerHTML = html;
}}

function _drpNav(dir) {{
  // Move both calendars together
  let lm = _drp.leftMonth + dir;
  let ly = _drp.leftYear;
  if (lm < 0)  {{ lm = 11; ly--; }}
  if (lm > 11) {{ lm = 0;  ly++; }}
  let rm = lm + 1, ry = ly;
  if (rm > 11) {{ rm = 0; ry++; }}
  _drp.leftYear=ly; _drp.leftMonth=lm;
  _drp.rightYear=ry; _drp.rightMonth=rm;
  _drpRender();
}}

function _drpSelectDay(dateStr) {{
  if (_drp.focus === 'start') {{
    _drp.selStart = dateStr;
    // If end is before new start, clear it
    if (_drp.selEnd && _drp.selEnd < dateStr) _drp.selEnd = null;
    _drp.focus = 'end';
  }} else {{
    if (_drp.selStart && dateStr < _drp.selStart) {{
      // Swap: clicked before start
      _drp.selEnd = _drp.selStart;
      _drp.selStart = dateStr;
      _drp.focus = 'start';
    }} else {{
      _drp.selEnd = dateStr;
      _drp.focus = 'start';
    }}
  }}
  _drpRender();
  _drpUpdateFocusUI();
}}

function drpShortcut(days) {{
  const end = new Date(); end.setHours(0,0,0,0);
  const start = new Date(end); start.setDate(start.getDate() - days + 1);
  _drp.selStart = _localDateStr(start);
  _drp.selEnd   = _localDateStr(end);
  // Snap calendar to show the range end
  const rm = end.getMonth(), ry = end.getFullYear();
  let lm = rm-1, ly = ry;
  if (lm<0) {{ lm=11; ly--; }}
  _drp.leftYear=ly; _drp.leftMonth=lm;
  _drp.rightYear=ry; _drp.rightMonth=rm;
  _drpRender();
  _drpUpdateFocusUI();
}}

function drpShortcutYear() {{
  // This year
  const now = new Date();
  const y = now.getFullYear();
  _drp.selStart = `${{y}}-01-01`;
  _drp.selEnd   = `${{y}}-12-31`;
  const ly=y, lm=0, rm=6, ry=y;
  _drp.leftYear=ly; _drp.leftMonth=lm;
  _drp.rightYear=ry; _drp.rightMonth=rm;
  _drpRender();
  _drpUpdateFocusUI();
}}

function applyDateRange() {{
  const start = _drp.selStart;
  const end   = _drp.selEnd;
  if (!start && !end) {{
    dateRange = {{ start: null, end: null }};
  }} else {{
    dateRange = {{
      start: start ? start + 'T00:00:00' : null,
      end:   end   ? end   + 'T23:59:59' : null,
    }};
  }}
  curPage = 1;
  const _a1 = document.getElementById('msgs');
  _a1.innerHTML = ''; delete _a1.dataset.prevDate; delete _a1.dataset.prevTsMs;
  renderMsgs();
  document.getElementById('date-range-picker').classList.remove('visible');
  if (window.CP && CP.onDateRange) CP.onDateRange();
}}

function clearDateRange() {{
  _drp.selStart = null; _drp.selEnd = null;
  _drp.focus = 'start';
  _drpRender();
  _drpUpdateFocusUI();
  dateRange = {{ start: null, end: null }};
  curPage = 1;
  const _a2 = document.getElementById('msgs');
  _a2.innerHTML = ''; delete _a2.dataset.prevDate; delete _a2.dataset.prevTsMs;
  renderMsgs();
  if (window.CP && CP.onDateRange) CP.onDateRange();
}}

// Close DRP on outside click
document.addEventListener('click', function(e) {{
  const drp = document.getElementById('date-range-picker');
  const btn = document.getElementById('hdr-dr-btn');
  if (drp && drp.classList.contains('visible')) {{
    if (!drp.contains(e.target) && e.target !== btn && !btn.contains(e.target)) {{
      drp.classList.remove('visible');
    }}
  }}
}}, true);

function filterMessagesByDate(messages) {{
  if (!dateRange.start && !dateRange.end) return messages;
  
  return messages.filter(m => {{
    const ts = m.ts;
    if (dateRange.start && ts < dateRange.start) return false;
    if (dateRange.end && ts > dateRange.end) return false;
    return true;
  }});
}}

// ── AUTHOR COLOR HELPER ────────────────────────────────────
function _authorHue(name) {{
  let h = 0;
  for (let c of String(name||'?')) h = (h * 31 + c.charCodeAt(0)) & 0xffff;
  return h % 360;
}}

// ── RENDER MESSAGES ────────────────────────────────────────
// ── MESSAGE ANNOTATION ────────────────────────────────────
// Pass 1: pure JS, no DOM — computes date-sep and continuation flags for the
// entire slice in one O(n) sweep.  Fast even for 10 000 messages.
function _annotateSlice(slice, initDate, initTsMs, initAuthor) {{
  const myName = USER.global_name || USER.username || '';
  let pDate   = initDate   || '';
  let pTsMs   = initTsMs   || 0;
  let pAuthor = initAuthor || '';
  return slice.map(m => {{
    const date       = m.ts.slice(0, 10);
    const tsMs       = Date.parse(m.ts) || 0;
    const authorName = (m.author && m.author.trim()) ? m.author : myName;
    const isOwn      = !m.author || m.author.trim() === myName;
    const needDateSep = date !== pDate;
    const isCont      = !needDateSep
                      && pTsMs > 0
                      && (tsMs - pTsMs) < 5 * 60 * 1000
                      && pAuthor === authorName;
    if (needDateSep) {{ pDate = date; pTsMs = 0; pAuthor = ''; }}
    pTsMs   = tsMs;
    pAuthor = authorName;
    return {{ m, date, authorName, isOwn, needDateSep, isCont }};
  }});
}}

// Pass 2: DOM build — converts pre-annotated items into a DocumentFragment.
// No state tracking needed here; all decisions are already made.
function _buildAnnotatedFragment(items) {{
  const frag = document.createDocumentFragment();
  items.forEach(({{ m, date, authorName, isOwn, needDateSep, isCont }}) => {{
    if (needDateSep) {{
      const sep = document.createElement('div');
      sep.className = 'date-sep';
      sep.setAttribute('data-date', date);
      sep.textContent = fmtDate(date);
      frag.appendChild(sep);
    }}

    const avHtml = (isOwn && HAS_AV)
      ? '<div class="msg-av has-gif"></div>'
      : `<div class="msg-av" style="background:hsl(${{_authorHue(authorName)}},58%,40%)">${{ini(authorName)}}</div>`;

    const authorColor = isOwn
      ? 'var(--blurple)'
      : `hsl(${{_authorHue(authorName)}},75%,68%)`;

    let body = '';
    if (!isCont) {{
      body += '<div class="msg-header">'
        + `<span class="msg-author" style="color:${{authorColor}}">${{esc(authorName)}}</span>`
        + '<span class="msg-ts">' + fmtTime(m.ts) + '</span>'
        + '</div>';
    }}
    if (m.c) {{
      // Tenor GIFs in message content — render as embed instead of plain link
      {MENTION_JS}
            // Replace linkified tenor URLs with iframe embeds
      contentHtml = contentHtml.replace(
        /<a href="(https?:[/][/]tenor[.]com[/]view[/][^"]+)"[^>]*>[^<]+<[/]a>/g,
        (match, url) => {{
          const tenorId = url.split('/').pop().split('-').pop();
          if (TENOR_THUMBS[tenorId] === null) return _mediaGone('gif', url);
          const _tthumb = TENOR_THUMBS[tenorId] || '';
          const _tStyle = _tthumb ? ` style="background-image:url('${{_tthumb}}')"` : '';
          return `<div class="att-tenor" data-tenor-id="${{tenorId}}"><iframe data-src="https://tenor.com/embed/${{tenorId}}" src="" allowfullscreen frameborder="0"></iframe><div class="att-tenor-thumb"${{_tStyle}}></div><div class="att-tenor-overlay"><span class="att-tenor-play-icon">${{SVG_TENOR_PLAY}}</span></div></div>`;
        }}
      );
      if (contentHtml.trim()) body += '<div class="msg-content">' + contentHtml + '</div>';
    }}
    if (m.a) {{
      m.a.split(' ').filter(Boolean).forEach(url => {{
        const cl  = url.split('?')[0].toLowerCase();
        const fn  = (url.split('/').pop() || 'file').split('?')[0];
        const fnl = fn.toLowerCase();
        // Tenor link stored as attachment
        if (/tenor[.]com[/]view[/]/.test(url)) {{
          const tenorId = url.split('/').pop().split('-').pop();
          if (TENOR_THUMBS[tenorId] === null) {{ body += _mediaGone('gif', url); return; }}
          const tenorThumb = TENOR_THUMBS[tenorId] || '';
          const thumbStyle = tenorThumb ? ` style="background-image:url('${{tenorThumb}}')"` : '';
          body += `<div class="att-tenor" data-tenor-id="${{tenorId}}">
  <iframe data-src="https://tenor.com/embed/${{tenorId}}" src="" allowfullscreen frameborder="0"></iframe>
  <div class="att-tenor-thumb"${{thumbStyle}}></div>
  <div class="att-tenor-overlay"><span class="att-tenor-play-icon">${{SVG_TENOR_PLAY}}</span></div>
</div>`;
        }} else if (/[.](jpg|jpeg|png|gif|webp)$/.test(cl)) {{
          const isGif = /[.]gif$/.test(cl);
          if (isGif) {{
            body += '<div class="att-gif-wrap" onclick="openLB(\\\'' + escUrl(url) + '\\\')" title="Click to enlarge">'
                  + '<img src="' + escUrl(url) + '" loading="lazy" onerror="_imgExpired(this)">'
                  + '<div class="gif-play-btn">${{SVG_GIF_PLAY}}</div>'
                  + '</div>';
          }} else {{
            body += '<div class="att-img" onclick="openLB(\\\'' + escUrl(url) + '\\\')" title="Click to enlarge">'
                  + '<img src="' + escUrl(url) + '" loading="lazy" onerror="_imgExpired(this)">'
                  + '</div>';
          }}
        }} else if (/[.](mp4|mov|webm|mkv|m4v|avi)$/.test(cl)) {{
          const vidId = 'vid_' + Math.random().toString(36).slice(2, 8);
          body += `<div class="att-video-wrap paused" id="wrap_${{vidId}}">
  <video id="${{vidId}}" preload="metadata"
    onclick="vidTogglePlay('${{vidId}}')"
    onplay="vidOnPlay('${{vidId}}')"
    onpause="vidOnPause('${{vidId}}')"
    ontimeupdate="vidOnTime('${{vidId}}')"
    onloadedmetadata="vidOnMeta('${{vidId}}')"
    onerror="_vidExpired('${{vidId}}','${{escUrl(url)}}')"
  ><source src="${{escUrl(url)}}" onerror="_vidExpired('${{vidId}}','${{escUrl(url)}}')" ></video>
  <button class="vid-play-btn" id="pbtn_${{vidId}}" onclick="vidTogglePlay('${{vidId}}')">${{SVG_PLAY}}</button>
  <!-- progress bar — hidden when fullscreen -->
  <div class="vid-progress-wrap" id="vprog_${{vidId}}"
    onmousedown="vidSeekStart(event,'${{vidId}}')"
    ontouchstart="vidSeekStart(event,'${{vidId}}')">
    <div class="vid-progress-bg">
      <div class="vid-progress-fill" id="vpfill_${{vidId}}"></div>
    </div>
    <div class="vid-progress-thumb" id="vpthumb_${{vidId}}"></div>
  </div>
  <div class="vid-controls">
    <button class="vid-vol-btn" id="vico_${{vidId}}" onclick="toggleVidMute('${{vidId}}',this)">🔊</button>
    <input type="range" class="vid-slider" id="vslider_${{vidId}}" min="0" max="1" step="0.05" value="1" style="--vol-pct:100%" oninput="setVidVol('${{vidId}}',this)">
    <span class="vid-time" id="vtime_${{vidId}}">0:00</span>
    <button class="vid-action-btn" title="Picture in Picture" onclick="vidPiP('${{vidId}}')">⧉</button>
    <button class="vid-action-btn" title="Fullscreen" onclick="vidFullscreen('${{vidId}}')">⛶</button>
  </div>
</div>`;
        }} else if (/[.](ogg|mp3|m4a|wav|opus|flac|aac)$/.test(cl) || /voice-message/.test(fnl)) {{
          const isVoice = /voice.?message/.test(fnl) || /[.]ogg$/.test(cl);
          const audId = 'aud_' + Math.random().toString(36).slice(2,9);
          body += `<div class="att-voice" id="wrap_${{audId}}">
  <span class="att-voice-ico">${{isVoice ? '🎙️' : '🎵'}}</span>
  <button class="aud-play-btn" id="pbtn_${{audId}}" onclick="audToggle('${{audId}}')" aria-label="Play">▶</button>
  <div class="aud-progress-wrap" id="pbar_${{audId}}" onmousedown="audStartDrag(event,'${{audId}}')" ontouchstart="audStartDrag(event,'${{audId}}')">
    <div class="aud-progress-fill" id="pfill_${{audId}}"></div>
    <div class="aud-progress-thumb" id="pthumb_${{audId}}"></div>
  </div>
  <span class="aud-time" id="ptime_${{audId}}">0:00</span>
  <div class="aud-vol-wrap">
    <button class="aud-vol-btn" id="vbtn_${{audId}}" onclick="audToggleMute('${{audId}}',this)">🔊</button>
    <input class="aud-vol-slider" id="vslider_${{audId}}" type="range" min="0" max="1" step="0.05" value="1"
      oninput="audSetVol('${{audId}}',this)" style="--avol:100%">
  </div>
  <audio id="${{audId}}" preload="metadata" src="${{escUrl(url)}}"
    ontimeupdate="audUpdate('${{audId}}')" onended="audEnded('${{audId}}')" onloadedmetadata="audMeta('${{audId}}')"></audio>
</div>`;
        }} else {{
          body += '<a class="att-file" href="' + escUrl(url) + '" target="_blank" rel="noopener">📎 ' + esc(fn) + '</a>';
        }}
      }});
    }}

    const row = document.createElement('div');
    row.className = 'msg' + (isCont ? ' cont' : '');
    if (m.id) row.dataset.mid = m.id;
    row.innerHTML =
      '<div class="msg-av-col">' +
        (isCont ? '<div class="msg-ts-hover">' + fmtTimeShort(m.ts) + '</div>' : avHtml) +
      '</div>' +
      '<div class="msg-body">' + body + '</div>';
    frag.appendChild(row);
  }});
  return frag;
}}

// ── APPEND (initial load) — uses dataset state for continuity across pages ──
function _buildMsgRows(slice, method) {{
  const area = document.getElementById('msgs');
  const initDate   = method === 'append' ? (area.dataset.prevDate   || '') : '';
  const initTsMs   = method === 'append' ? parseInt(area.dataset.prevTsMs || '0') : 0;
  const initAuthor = method === 'append' ? (area.dataset.prevAuthor || '') : '';

  const annotated = _annotateSlice(slice, initDate, initTsMs, initAuthor);
  const frag      = _buildAnnotatedFragment(annotated);

  if (method === 'prepend') {{
    area.prepend(frag);
  }} else {{
    area.appendChild(frag);
    // Save state for next append call
    if (annotated.length) {{
      const last = annotated[annotated.length - 1];
      area.dataset.prevDate   = last.date;
      area.dataset.prevTsMs   = String(Date.parse(last.m.ts) || 0);
      area.dataset.prevAuthor = last.authorName;
    }}
  }}
}}

function updateNav(rem = 0) {{
  const na = document.getElementById('nav-area');
  const nb = document.getElementById('nav-buttons');
  if (!nb) return;
  const isEl = LANG === 'el';
  const loadTxt = isEl ? 'Φόρτωση παλαιότερων' : 'Load older';
  nb.innerHTML =
    '<div class="nav-group">' +
      '<button class="btn-nav" onclick="goToFirst()" title="' + (isEl?'Πρώτο μήνυμα':'First message') + '">' +
        '<span class="nav-arrow">↑</span>' +
        '<span class="nav-lbl">' + (isEl?'Πρώτο':'Top') + '</span>' +
      '</button>' +
      '<button class="btn-nav" onclick="goToLast()" title="' + (isEl?'Τελευταίο μήνυμα':'Last message') + '">' +
        '<span class="nav-arrow">↓</span>' +
        '<span class="nav-lbl">' + (isEl?'Τελευταίο':'Bottom') + '</span>' +
      '</button>' +
    '</div>' +
    '<button id="btm-load-all-btn" onclick="loadMore(true)" style="display:' + (rem > 0 ? 'inline-flex' : 'none') + '">' +
      loadTxt +
    '</button>' +
    '<div style="width:80px"></div>';
  na.style.display = 'flex';
}}

function renderMsgs() {{
  if (!curCh) return;
  // restore nav buttons visibility
  const _nb = document.getElementById('nav-buttons');
  if (_nb) _nb.style.visibility = 'visible';
  const all   = filterMessagesByDate(getMsgs(curCh.id));
  const area  = document.getElementById('msgs');
  const lm    = document.getElementById('load-area');
  
  const start = Math.max(0, all.length - curPage * PER_PAGE);
  const end   = all.length - (curPage - 1) * PER_PAGE;
  const slice = all.slice(start, end);

  _buildMsgRows(slice, 'append');

  lm.innerHTML = '';
  lm.style.display = 'none';
  const btmAllBtn = document.getElementById('btm-load-all-btn');
  if (btmAllBtn) {{
    btmAllBtn.style.display = start > 0 ? 'block' : 'none';
  }}
  updateNav(start);

  if (curPage === 1) area.scrollTop = area.scrollHeight;
}}

function loadMore(loadAll = false) {{
  if (!curCh || isLoadingMsgs) return;
  const all  = filterMessagesByDate(getMsgs(curCh.id));
  const lm   = document.getElementById('load-area');
  const area = document.getElementById('msgs');

  isLoadingMsgs = true;
  if (loadAll) allMsgsLoaded = true;
  curPage++;

  const start = Math.max(0, all.length - curPage * PER_PAGE);
  const end   = all.length - (curPage - 1) * PER_PAGE;
  const slice = loadAll ? all.slice(0, end) : all.slice(start, end);
  const total = slice.length;

  if (!total) {{ isLoadingMsgs = false; return; }}

  _lockNav(true);

  // Show slim progress strip in nav-area
  function _setProgress(pct, done, total) {{
    const np  = document.getElementById('nav-progress');
    const npf = document.getElementById('nav-progress-fill');
    const npl = document.getElementById('nav-progress-lbl');
    if (!np) return;
    if (pct < 0) {{ np.classList.remove('active'); return; }}
    np.classList.add('active');
    if (npf) npf.style.width = pct + '%';
    if (npl) npl.textContent = done + ' / ' + total;
  }}

  _setProgress(0, 0, total);

  const oldScrollTop = area.scrollTop;
  const oldHeight    = area.scrollHeight;

  // Phase 1: Annotate entire slice in one sync JS pass
  const annotated = _annotateSlice(slice);

  // Phase 2: Split into chunks
  const CHUNK = 200;
  const chunks = [];
  for (let i = 0; i < annotated.length; i += CHUNK) {{
    chunks.push(annotated.slice(i, i + CHUNK));
  }}

  // Phase 3: Build DocumentFragments per rAF
  const frags = [];
  let bIdx = 0;

  function buildPhase() {{
    if (bIdx >= chunks.length) {{
      // Phase 4: Prepend frags in reverse order
      let pIdx = frags.length - 1;
      function prependPhase() {{
        if (pIdx < 0) {{
          const newHeight   = area.scrollHeight;
          const addedHeight = newHeight - oldHeight;
          isLoadingMsgs = false;
          _setProgress(-1, 0, 0);
          const rem = loadAll ? 0 : Math.max(0, all.length - curPage * PER_PAGE);
          const btn = document.getElementById('btm-load-all-btn');
          if (btn) btn.style.display = rem > 0 ? 'inline-flex' : 'none';
          updateNav(rem);
          area.scrollTop = loadAll ? area.scrollHeight : oldScrollTop + addedHeight;
          _lockNav(false);
          return;
        }}
        area.prepend(frags[pIdx]);
        pIdx--;
        const done = frags.length - 1 - pIdx;
        const pct  = Math.round((done / frags.length) * 100);
        _setProgress(pct, Math.min(done * CHUNK, total), total);
        requestAnimationFrame(prependPhase);
      }}
      requestAnimationFrame(prependPhase);
      return;
    }}
    frags.push(_buildAnnotatedFragment(chunks[bIdx]));
    bIdx++;
    const pct = Math.round((bIdx / chunks.length) * 50);
    _setProgress(pct, Math.min(bIdx * CHUNK, total), total);
    requestAnimationFrame(buildPhase);
  }}

  requestAnimationFrame(buildPhase);
}}

// ── DEFERRED TASK RUNNER ─────────────────────────────────────
// Yields control to the browser before running heavy work,
// preventing long tasks on the main thread (INP fix).
function _defer(fn) {{
  if (typeof scheduler !== 'undefined' && scheduler.postTask) {{
    scheduler.postTask(fn, {{ priority: 'user-blocking' }});
  }} else {{
    setTimeout(fn, 0);
  }}
}}

// Disable btn-nav during heavy operations (visual feedback + prevents re-entry)
function _lockNav(lock) {{
  document.querySelectorAll('.btn-nav, #btm-load-all-btn').forEach(b => {{
    b.disabled = lock;
    b.style.opacity = lock ? '0.45' : '';
    b.style.cursor  = lock ? 'wait' : '';
  }});
}}

function goToFirst() {{
  if (!curCh || isLoadingMsgs) return;
  const area = document.getElementById('msgs');
  if (allMsgsLoaded) {{ area.scrollTop = 0; return; }}
  _lockNav(true);
  _defer(() => {{
    const all = filterMessagesByDate(getMsgs(curCh.id));
    const totalPages = Math.ceil(all.length / PER_PAGE);
    curPage = totalPages;
    area.innerHTML = '';
    delete area.dataset.prevDate;
    delete area.dataset.prevTsMs;
    delete area.dataset.prevAuthor;
    renderMsgs();
    area.scrollTop = 0;
    _lockNav(false);
  }});
}}

function goToLast() {{
  if (!curCh || isLoadingMsgs) return;
  const area = document.getElementById('msgs');
  if (allMsgsLoaded) {{ area.scrollTop = area.scrollHeight; return; }}
  _lockNav(true);
  _defer(() => {{
    curPage = 1;
    area.innerHTML = '';
    delete area.dataset.prevDate;
    delete area.dataset.prevTsMs;
    delete area.dataset.prevAuthor;
    renderMsgs();
    requestAnimationFrame(() => {{
      area.scrollTop = area.scrollHeight;
      _lockNav(false);
    }});
  }});
}}

// ── CHART DEFAULTS ─────────────────────────────────────────
const _CHART_DEFAULTS = {{
  responsive: true,
  maintainAspectRatio: false,
  interaction: {{ mode: 'index', intersect: false }},
  animation: window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches ? false : {{ duration: 520, easing: 'easeOutCubic' }},
  plugins: {{
    legend: {{ display: false }},
    tooltip: {{
      borderWidth: 1,
      titleFont: {{ family: "'JetBrains Mono',monospace", size: 11, weight: '500' }},
      bodyFont: {{ family: "'Sofia Sans',sans-serif", size: 13 }},
      padding: {{ top:10, bottom:10, left:14, right:14 }},
      cornerRadius: 8,
      displayColors: false,
      callbacks: {{
        title: (ctx) => ctx[0].label,
        label: (ctx) => `  ${{Number(ctx.raw).toLocaleString(_loc())}} ${{LANG==='el'?'μηνύματα':'messages'}}`
      }}
    }},
  }},
  scales: {{
    x: {{
      grid: {{ display: false, drawBorder: false }},
      ticks: {{
        font: {{ family: "'JetBrains Mono',monospace", size: 9 }},
        maxRotation: 0,
        autoSkip: true,
        maxTicksLimit: 8
      }},
      border: {{ display: false }}
    }},
    y: {{
      grid: {{
        drawBorder: false,
      }},
      ticks: {{
        font: {{ family: "'JetBrains Mono',monospace", size: 9 }},
        callback: v => fmt(v),
        maxTicksLimit: 4
      }},
      border: {{ display: false }},
      beginAtZero: true
    }},
  }},
}};

let _charts = {{}};
let _activityTab = 'month';

// ── ACTIVITY CHART FUNCTIONS ──────────────────────────────
function getActivityDataset(tab) {{
  const loc = _loc();
  if (tab === 'month') {{
    const multiYear = STATS.monthly.length && STATS.monthly[0][0].slice(0, 4) !== STATS.monthly[STATS.monthly.length - 1][0].slice(0, 4);
    return {{
      labels: STATS.monthly.map(([ym]) => {{
        const [y, m] = ym.split('-').map(Number);
        const mon = new Date(y, m - 1, 1).toLocaleDateString(loc, {{ month: 'short' }}).replace('.', '');
        return multiYear ? `${{mon}} '${{String(y).slice(2)}}` : mon;
      }}),
      data:   STATS.monthly.map(m => m[1]),
      skip:   1
    }};
  }}

  if (tab === '90d' || tab === '30d' || tab === '7d') {{
    const limit = tab === '90d' ? 90 : (tab === '30d' ? 30 : 7);
    const skip  = tab === '90d' ? 7 : (tab === '30d' ? 3 : 1);
    // Real calendar days ending on the last day with messages (empty days count as 0)
    const dataMap = Object.fromEntries(STATS.daily);
    const last = STATS.daily.length ? STATS.daily[STATS.daily.length - 1][0] : _localDateStr(new Date());
    const [ly, lm, ld] = last.split('-').map(Number);
    const keys = [];
    for (let i = limit - 1; i >= 0; i--) keys.push(_localDateStr(new Date(ly, lm - 1, ld - i)));
    return {{
      labels: keys.map(k => {{
        const [y, m, d] = k.split('-').map(Number);
        return new Date(y, m - 1, d).toLocaleDateString(loc, {{ day: 'numeric', month: 'short' }}).replace('.', '');
      }}),
      data: keys.map(k => dataMap[k] || 0),
      skip: skip
    }};
  }}

  if (tab === 'hour') {{
    return {{
      labels: STATS.hourly.map((_,i)=>`${{String(i).padStart(2,'0')}}:00`),
      data:   STATS.hourly,
      skip:   3
    }};
  }}

  return {{ labels:[], data:[], skip:1 }};
}}

const _tabLabels = {{
  el: {{
    month: 'Μηνύματα ανά μήνα, από την αρχή',
    '90d': 'Μηνύματα ανά μέρα, τελευταίες 90 μέρες',
    '30d': 'Μηνύματα ανά μέρα, τελευταίες 30 μέρες',
    '7d':  'Μηνύματα ανά μέρα, τελευταία εβδομάδα',
    hour:  'Μηνύματα ανά ώρα της ημέρας',
  }},
  en: {{
    month: 'Messages per month, all time',
    '90d': 'Messages per day, last 90 days',
    '30d': 'Messages per day, last 30 days',
    '7d':  'Messages per day, last 7 days',
    hour:  'Messages by hour of day',
  }},
}};

function setActivityTab(btn, tab) {{
  _activityTab = tab;
  document.querySelectorAll('.activity-tab').forEach(b=>b.classList.remove('on'));
  btn.classList.add('on');
  const sub = document.getElementById('activity-subtitle-el');
  if (sub) sub.textContent = (_tabLabels[LANG]||_tabLabels.el)[tab] || '';
  drawActivity();
}}

function drawActivity() {{
  if (typeof Chart === 'undefined') return;   // library failed to load
  const cv = document.getElementById('c-activity');
  if (!cv) return;
  if (_charts['activity']) _charts['activity'].destroy();

  const {{ labels, data, skip }} = getActivityDataset(_activityTab);

  const ctx2d = cv.getContext('2d');
  const h = cv.offsetHeight || 150;
  const styles = getComputedStyle(cv);
  const ink = name => styles.getPropertyValue(name).trim();
  const accent = ink('--accent-ink');
  const grad = ctx2d.createLinearGradient(0, 0, 0, h);
  grad.addColorStop(0, ink('--accent-wash'));
  grad.addColorStop(1, 'transparent');
  const defaults = _CHART_DEFAULTS, axes = defaults.scales;

  _charts['activity'] = new Chart(cv, {{
    type: 'line',
    data: {{
      labels,
      datasets: [{{
        data,
        tension: 0.32,
        borderWidth: 1.75,
        borderColor: accent,
        backgroundColor: grad,
        fill: true,
        pointRadius: 0,
        pointHoverRadius: 5,
        pointHoverBackgroundColor: ink('--bg2'),
        pointHoverBorderColor: accent,
        pointHoverBorderWidth: 2,
        pointHitRadius: 12,
      }}]
    }},
    options: {{
      ...defaults,
      plugins: {{
        ...defaults.plugins,
        tooltip: {{
          ...defaults.plugins.tooltip,
          backgroundColor: ink('--float'),
          borderColor: ink('--line2'),
          titleColor: ink('--text'),
          bodyColor: ink('--text2')
        }}
      }},
      scales: {{
        x: {{
          ...axes.x,
          ticks: {{
            ...axes.x.ticks, color: ink('--muted'),
            callback: (v, i) => i % skip === 0 ? labels[i] : ''
          }}
        }},
        y: {{
          ...axes.y,
          grid: {{ ...axes.y.grid, color: ink('--line') }},
          ticks: {{ ...axes.y.ticks, color: ink('--muted') }}
        }}
      }}
    }}
  }});
}}

// ── MEDIA PANEL ─────────────────────────────────────────────────────────────

// SVG icon maps — link icons
const _MP_LSVG = {{
  youtube:     `<svg viewBox="0 0 24 24" fill="#FF0000"><path d="M23.5 6.2a3 3 0 0 0-2.1-2.1C19.5 3.5 12 3.5 12 3.5s-7.5 0-9.4.6A3 3 0 0 0 .5 6.2C0 8.1 0 12 0 12s0 3.9.5 5.8a3 3 0 0 0 2.1 2.1c1.9.6 9.4.6 9.4.6s7.5 0 9.4-.6a3 3 0 0 0 2.1-2.1C24 15.9 24 12 24 12s0-3.9-.5-5.8zM9.7 15.5V8.5l6.3 3.5-6.3 3.5z"/></svg>`,
  github:      `<svg viewBox="0 0 24 24" fill="#fff"><path d="M12 .3a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.5-1.4-1.3-1.8-1.3-1.8-1.1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.7-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2 0-.4-.5-1.6.2-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0C17 4.7 18 5 18 5c.7 1.6.2 2.8.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .3"/></svg>`,
  steam:       `<svg viewBox="0 0 24 24"><rect width="24" height="24" rx="4" fill="#1b2838"/><path fill="#c7d5e0" d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 4c2.21 0 4 1.79 4 4s-1.79 4-4 4-4-1.79-4-4 1.79-4 4-4zm0 14c-2.67 0-5.03-1.31-6.48-3.32A7.96 7.96 0 0 1 9.5 15.5c.75.31 1.56.5 2.5.5s1.75-.19 2.5-.5a7.96 7.96 0 0 1 3.98 1.18C17.03 18.69 14.67 20 12 20z"/></svg>`,
  spotify:     `<svg viewBox="0 0 24 24" fill="#1DB954"><path d="M12 0C5.4 0 0 5.4 0 12s5.4 12 12 12 12-5.4 12-12S18.7 0 12 0zm5.5 17.3c-.2.4-.7.5-1 .3-2.8-1.7-6.4-2.1-10.6-1.1-.4.1-.8-.2-.9-.5-.1-.4.2-.8.5-.9 4.6-1 8.5-.6 11.6 1.3.5.2.5.7.4 0.9zm1.5-3.3c-.3.4-.8.6-1.3.3-3.2-2-8.1-2.6-11.9-1.4-.5.1-1-.1-1.1-.6-.1-.5.1-1 .6-1.1 4.4-1.3 9.8-.7 13.5 1.6.4.2.6.8.2 1.2zm.1-3.4C15.2 8.4 8.8 8.2 5.2 9.3c-.6.2-1.2-.2-1.4-.7-.2-.6.2-1.2.7-1.4C9 5.9 16 6.1 20.4 8.5c.5.3.7 1 .4 1.6-.3.4-.9.6-1.3.3 0 .2 0 .2 0 .2z"/></svg>`,
  twitter:     `<svg viewBox="0 0 24 24" fill="#1DA1F2"><path d="M23.95 4.57a10 10 0 01-2.82.775 4.96 4.96 0 002.16-2.72c-.95.56-2 .96-3.13 1.18a4.92 4.92 0 00-8.38 4.48C7.69 8.1 4.07 6.13 1.64 3.16a4.82 4.82 0 00-.67 2.48c0 1.71.87 3.21 2.19 4.1a4.9 4.9 0 01-2.23-.62v.06a4.92 4.92 0 003.95 4.83 5 5 0 01-2.21.08 4.94 4.94 0 004.6 3.42 9.87 9.87 0 01-6.1 2.1c-.4 0-.78-.02-1.17-.07a13.99 13.99 0 007.56 2.21c9.05 0 14-7.5 14-13.99 0-.21 0-.42-.02-.63A9.94 9.94 0 0024 4.59z"/></svg>`,
  discord:     `<svg viewBox="0 0 24 24" fill="#5865F2"><path d="M20.3 4.4a19.8 19.8 0 0 0-4.9-1.5.07.07 0 0 0-.08.04c-.21.37-.44.86-.61 1.25a18.3 18.3 0 0 0-5.49 0 12.6 12.6 0 0 0-.62-1.25.08.08 0 0 0-.08-.04A19.7 19.7 0 0 0 3.7 4.4a.07.07 0 0 0-.03.03C.53 9.05-.32 13.58.1 18.06a.08.08 0 0 0 .03.05 19.9 19.9 0 0 0 6 3.03.08.08 0 0 0 .08-.03c.46-.63.87-1.3 1.23-2a.08.08 0 0 0-.04-.1 13.1 13.1 0 0 1-1.87-.9.08.08 0 0 1 0-.13c.13-.1.25-.2.37-.29a.07.07 0 0 1 .08-.01c3.93 1.79 8.18 1.79 12.06 0a.07.07 0 0 1 .08.01c.12.1.25.2.37.29a.08.08 0 0 1-.01.13 12.3 12.3 0 0 1-1.87.89.08.08 0 0 0-.04.11c.36.7.77 1.36 1.23 1.99a.08.08 0 0 0 .08.03 19.8 19.8 0 0 0 6-3.03.07.07 0 0 0 .03-.05c.5-5.18-.84-9.67-3.55-13.66a.06.06 0 0 0-.03-.03zM8.02 15.3c-1.18 0-2.16-1.08-2.16-2.42s.96-2.42 2.16-2.42c1.21 0 2.17 1.1 2.16 2.42 0 1.34-.96 2.42-2.16 2.42zm7.97 0c-1.18 0-2.16-1.08-2.16-2.42s.96-2.42 2.16-2.42c1.21 0 2.17 1.1 2.16 2.42 0 1.34-.95 2.42-2.16 2.42z"/></svg>`,
  twitch:      `<svg viewBox="0 0 24 24" fill="#9146FF"><path d="M11.6 4.7h1.7v5.2h-1.7zm4.7 0H18v5.2h-1.7zM6 0L1.7 4.3v15.4h5.1V24l4.3-4.3h3.4l8.3-8.3V0H6zm14.6 10.9l-3.4 3.4h-3.4l-3 3v-3H7V1.7h13.6v9.2z"/></svg>`,
  reddit:      `<svg viewBox="0 0 24 24" fill="#FF4500"><path d="M12 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0zm5 4.7a1.25 1.25 0 0 1 0 2.5 1.25 1.25 0 0 1-2.5-.05l-2.6-.55-.8 3.75c1.82.07 3.48.63 4.67 1.49.31-.31.73-.49 1.21-.49.97 0 1.75.79 1.75 1.75 0 .72-.44 1.33-1.01 1.61.03.17.04.35.04.52 0 2.7-3.13 4.87-7 4.87s-7-2.17-7-4.87c0-.18.01-.37.04-.53a1.75 1.75 0 0 1-1.01-1.61c0-.97.79-1.75 1.75-1.75.46 0 .9.2 1.21.49 1.19-.88 2.87-1.43 4.74-1.49l.89-4.18a.34.34 0 0 1 .38-.24l2.91.62zM9.25 12c-.69 0-1.25.56-1.25 1.25s.56 1.25 1.25 1.25S10.5 13.94 10.5 13.25 9.94 12 9.25 12zm5.5 0c-.69 0-1.25.56-1.25 1.25s.56 1.25 1.25 1.25 1.25-.56 1.25-1.25S15.44 12 14.75 12zm-5.47 4a.33.33 0 0 0-.23.56c.84.84 2.48.91 2.96.91.48 0 2.1-.06 2.96-.91a.36.36 0 0 0-.46-.55c-.55.53-1.68.73-2.51.73s-1.98-.2-2.51-.73a.33.33 0 0 0-.21-.01z"/></svg>`,
  instagram:   `<svg viewBox="0 0 24 24"><defs><linearGradient id="ig_mp" x1="0%" y1="100%" x2="100%" y2="0%"><stop offset="0%" stop-color="#FD5949"/><stop offset="50%" stop-color="#D6249F"/><stop offset="100%" stop-color="#285AEB"/></linearGradient></defs><path fill="url(#ig_mp)" d="M12 2.2c3.2 0 3.6.01 4.85.07 3.25.15 4.77 1.69 4.92 4.92.06 1.27.07 1.65.07 4.85 0 3.2-.01 3.58-.07 4.85-.15 3.22-1.66 4.77-4.92 4.92-1.25.06-1.63.07-4.85.07-3.2 0-3.58-.01-4.85-.07-3.26-.15-4.77-1.7-4.92-4.92C2.17 15.58 2.16 15.2 2.16 12c0-3.2.01-3.58.07-4.85C2.38 3.89 3.9 2.37 7.15 2.27 8.42 2.21 8.8 2.2 12 2.2zm0-2.2C8.74 0 8.33.01 7.05.07 2.7.27.27 2.7.07 7.05.01 8.33 0 8.74 0 12c0 3.26.01 3.67.07 4.95.2 4.36 2.62 6.78 6.98 6.98C8.33 23.99 8.74 24 12 24c3.26 0 3.67-.01 4.95-.07 4.35-.2 6.78-2.62 6.98-6.98C23.99 15.67 24 15.26 24 12c0-3.26-.01-3.67-.07-4.95C23.78 2.7 21.36.27 17.05.07 15.67.01 15.26 0 12 0zm0 5.84a6.16 6.16 0 1 0 0 12.32A6.16 6.16 0 0 0 12 5.84zM12 16a4 4 0 1 1 0-8 4 4 0 0 1 0 8zm6.4-11.85a1.44 1.44 0 1 0 0 2.88 1.44 1.44 0 0 0 0-2.88z"/></svg>`,
  tiktok:      `<svg viewBox="0 0 24 24"><path fill="#fff" d="M19.59 6.69a4.83 4.83 0 01-3.77-4.25V2h-3.45v13.67a2.89 2.89 0 01-2.88 2.5 2.89 2.89 0 01-2.89-2.89 2.89 2.89 0 012.89-2.89c.28 0 .54.04.79.1V9.01a6.27 6.27 0 00-.79-.05 6.34 6.34 0 00-6.34 6.34 6.34 6.34 0 006.34 6.34 6.34 6.34 0 006.33-6.34V8.69a8.22 8.22 0 004.84 1.56V6.79a4.85 4.85 0 01-1.07-.1z"/></svg>`,
  googledrive: `<svg viewBox="0 0 87.3 78"><path fill="#0066da" d="M6.6 66.85l3.85 6.65c.8 1.4 1.95 2.5 3.3 3.3l13.75-23.8H0c0 1.55.4 3.1 1.2 4.5z"/><path fill="#00ac47" d="M43.65 25L29.9 1.2C28.55 2 27.4 3.1 26.6 4.5L1.2 48.5A9 9 0 0 0 0 53h27.5z"/><path fill="#ea4335" d="M73.55 76.8c1.35-.8 2.5-1.9 3.3-3.3l1.6-2.75 7.65-13.25c.8-1.4 1.2-2.95 1.2-4.5H59.8L73.55 76.8z"/><path fill="#00832d" d="M43.65 25L57.4 1.2C56.05.4 54.5 0 52.9 0H34.4c-1.6 0-3.15.45-4.5 1.2z"/><path fill="#2684fc" d="M59.8 53H27.5L13.75 76.8c1.35.8 2.9 1.2 4.5 1.2h50.8c1.6 0 3.15-.45 4.5-1.2z"/><path fill="#ffba00" d="M73.4 26.5l-12.8-22.2c-.8-1.4-1.95-2.5-3.3-3.3L43.65 25 59.8 53h27.45c0-1.55-.4-3.1-1.2-4.5z"/></svg>`,
  dropbox:     `<svg viewBox="0 0 24 24" fill="#0061FF"><path d="M6 2L0 6l6 4 6-4zM18 2l-6 4 6 4 6-4zM0 14l6 4 6-4-6-4zM18 10l-6 4 6 4 6-4zM6 19l6 4 6-4-6-4z"/></svg>`,
  soundcloud:  `<svg viewBox="0 0 24 24" fill="#FF5500"><path d="M1.2 13.2c-.1.4.1.8.5.9.4.1.8-.1.9-.5l.6-3-.6-3c-.1-.4-.5-.6-.9-.5-.4.1-.6.5-.5.9l.5 2.6-.5 2.6zm2.1 1.6c-.1.5.2.9.7 1 .5.1.9-.2 1-.7l.5-2.5-.5-2.6c-.1-.5-.5-.8-1-.7-.5.1-.8.5-.7 1l.4 2.3-.4 2.2zm2.3.9c-.1.5.3 1 .8 1.1.5.1 1-.3 1.1-.8l.4-2.3-.4-2.4c-.1-.5-.6-.9-1.1-.8-.5.1-.9.6-.8 1.1l.3 2.1-.3 2.1zm2.4.4c-.1.6.3 1.1.9 1.2.6.1 1.1-.3 1.2-.9l.4-2.4-.4-2.5c-.1-.6-.6-1-1.2-.9-.6.1-1 .6-.9 1.2l.3 2.2-.3 2.1zm2.5-.4c0 .6.5 1.1 1.1 1.1.6 0 1.1-.5 1.1-1.1l.3-2.1-.3-2.2c0-.6-.5-1.1-1.1-1.1-.6 0-1.1.5-1.1 1.1l-.3 2.2.3 2.1zm6.3-7.8c-.3 0-.5.1-.8.2-.4-2.8-2.8-4.9-5.7-4.9-1 0-1.9.3-2.7.7v9.5h9.2c1.5 0 2.7-1.2 2.7-2.7 0-1.6-1.2-2.8-2.7-2.8z"/></svg>`,
  linkedin:    `<svg viewBox="0 0 24 24" fill="#0A66C2"><path d="M20.45 20.45h-3.55v-5.57c0-1.33-.03-3.04-1.85-3.04-1.85 0-2.14 1.44-2.14 2.94v5.67H9.37V9h3.41v1.56h.05c.48-.9 1.64-1.85 3.37-1.85 3.6 0 4.27 2.37 4.27 5.46v6.28zM5.34 7.43a2.06 2.06 0 1 1 0-4.12 2.06 2.06 0 0 1 0 4.12zM7.12 20.45H3.56V9h3.56v11.45zM22.22 0H1.77C.79 0 0 .77 0 1.73v20.54C0 23.23.8 24 1.77 24h20.45C23.2 24 24 23.23 24 22.27V1.73C24 .77 23.2 0 22.22 0z"/></svg>`,
  tenor:       `<svg viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="#1DB1FF"/><text x="12" y="17" font-size="11" font-weight="900" fill="white" text-anchor="middle" font-family="Arial,sans-serif">GIF</text></svg>`,
  patreon:     `<svg viewBox="0 0 24 24" fill="#F96854"><path d="M14.82 2.41c3.96 0 7.18 3.24 7.18 7.21 0 3.96-3.22 7.18-7.18 7.18-3.98 0-7.21-3.22-7.21-7.18 0-3.97 3.23-7.21 7.21-7.21M2 21.6h3.5V2.41H2V21.6z"/></svg>`,
  imgur:       `<svg viewBox="0 0 24 24" fill="#1BB76E"><path d="M14.02 3.67c1.1.28 1.83 1.3 1.76 2.43l-.49 8.4c-.08 1.43-1.3 2.5-2.73 2.42-1.43-.08-2.5-1.3-2.42-2.73l.49-8.4c.07-1.14 1.01-2.02 2.14-2.02.42 0 .83.12 1.18.36l.07-.46zM8 3.5c1.38 0 2.5 1.12 2.5 2.5S9.38 8.5 8 8.5 5.5 7.38 5.5 6 6.62 3.5 8 3.5zm0 9c1.38 0 2.5 1.12 2.5 2.5S9.38 17.5 8 17.5 5.5 16.38 5.5 15 6.62 12 8 12z"/></svg>`,
  default:     `<svg viewBox="0 0 24 24" fill="none" stroke="#7289da" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10A15.3 15.3 0 0 1 8 12 15.3 15.3 0 0 1 12 2z" stroke-width="1.5"/></svg>`,
}};

// SVG icon maps — file type icons
const _MP_FSVG = {{
  pdf:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#E53935"/><path fill="rgba(255,255,255,.15)" d="M20 0l12 12v20H20z"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">PDF</text></svg>`,
  zip:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#FF8F00"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">ZIP</text></svg>`,
  rar:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#E65100"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">RAR</text></svg>`,
  '7z':  `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#E65100"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">7Z</text></svg>`,
  tar:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#BF360C"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">TAR</text></svg>`,
  gz:     `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#BF360C"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">GZ</text></svg>`,
  mp3:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1DB954"/><circle cx="12" cy="22" r="4" fill="rgba(0,0,0,.4)"/><circle cx="12" cy="22" r="1.5" fill="#1DB954"/><rect x="14" y="8" width="2" height="14" rx="1" fill="rgba(255,255,255,.9)"/><rect x="18" y="11" width="2" height="11" rx="1" fill="rgba(255,255,255,.7)"/></svg>`,
  wav:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#00ACC1"/><path stroke="#fff" stroke-width="2" fill="none" d="M4 16 8 8 10 24 14 10 16 22 20 6 22 26 26 16 28 16"/></svg>`,
  flac:   `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#7E57C2"/><path stroke="#fff" stroke-width="2" fill="none" d="M4 16 8 8 10 24 14 10 16 22 20 6 22 26 26 16 28 16"/></svg>`,
  ogg:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#AB47BC"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">OGG</text></svg>`,
  mp4:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1565C0"/><polygon points="12,9 12,23 24,16" fill="#fff"/></svg>`,
  mov:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0D47A1"/><polygon points="12,9 12,23 24,16" fill="#fff"/></svg>`,
  webm:   `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1976D2"/><polygon points="12,9 12,23 24,16" fill="#fff"/></svg>`,
  mkv:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#283593"/><polygon points="12,9 12,23 24,16" fill="#fff"/></svg>`,
  avi:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1A237E"/><polygon points="12,9 12,23 24,16" fill="#fff"/></svg>`,
  doc:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1565C0"/><path fill="rgba(255,255,255,.15)" d="M20 0l12 12v20H20z"/><text x="16" y="22" font-size="9" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">DOC</text></svg>`,
  docx:   `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1565C0"/><path fill="rgba(255,255,255,.15)" d="M20 0l12 12v20H20z"/><text x="16" y="22" font-size="8" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">DOCX</text></svg>`,
  xls:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#2E7D32"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">XLS</text></svg>`,
  xlsx:   `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#2E7D32"/><text x="16" y="22" font-size="8" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">XLSX</text></svg>`,
  csv:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#388E3C"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">CSV</text></svg>`,
  ppt:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#C62828"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">PPT</text></svg>`,
  pptx:   `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#C62828"/><text x="16" y="22" font-size="8" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">PPTX</text></svg>`,
  txt:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#37474F"/><line x1="8" y1="11" x2="24" y2="11" stroke="#fff" stroke-width="2"/><line x1="8" y1="16" x2="24" y2="16" stroke="#fff" stroke-width="2"/><line x1="8" y1="21" x2="18" y2="21" stroke="#fff" stroke-width="2"/></svg>`,
  json:   `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#F57F17"/><text x="16" y="22" font-size="9" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">JSON</text></svg>`,
  xml:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#00897B"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">XML</text></svg>`,
  html:   `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#E64A19"/><text x="16" y="22" font-size="8" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">HTML</text></svg>`,
  css:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1565C0"/><text x="16" y="22" font-size="10" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">CSS</text></svg>`,
  js:     `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#F9A825"/><text x="16" y="22" font-size="10" font-weight="700" fill="#333" text-anchor="middle" font-family="Arial">JS</text></svg>`,
  py:     `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1565C0"/><text x="16" y="22" font-size="10" font-weight="700" fill="#FFD600" text-anchor="middle" font-family="Arial">PY</text></svg>`,
  exe:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#455A64"/><text x="16" y="22" font-size="9" font-weight="700" fill="#90CAF9" text-anchor="middle" font-family="Arial">EXE</text></svg>`,
  apk:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#43A047"/><path fill="#fff" d="M10 18h12v2H10zM11 14l-3-5h2l2 3.5L14 9h2l-3 5M18 14l3-5h-2l-2 3.5L15 9h-2l3 5"/></svg>`,
  dmg:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#424242"/><text x="16" y="22" font-size="9" font-weight="700" fill="#90CAF9" text-anchor="middle" font-family="Arial">DMG</text></svg>`,
  iso:    `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#37474F"/><circle cx="16" cy="16" r="8" fill="none" stroke="#90CAF9" stroke-width="2"/><circle cx="16" cy="16" r="3" fill="none" stroke="#90CAF9" stroke-width="1.5"/></svg>`,
  default:`<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#37474F"/><path fill="#90CAF9" d="M10 6h8l6 6v14a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z" opacity=".7"/><path fill="#546E7A" d="M18 6l6 6h-6z"/></svg>`,
}};

function _mpLinkSvg(url) {{
  if (/tenor\\.com/i.test(url))                    return _MP_LSVG.tenor;
  if (/youtube\\.com|youtu\\.be/i.test(url))        return _MP_LSVG.youtube;
  if (/github\\.com/i.test(url))                   return _MP_LSVG.github;
  if (/store\\.steampowered|steamcommunity/i.test(url)) return _MP_LSVG.steam;
  if (/open\\.spotify|spotify\\.com/i.test(url))   return _MP_LSVG.spotify;
  if (/twitter\\.com|x\\.com/i.test(url))           return _MP_LSVG.twitter;
  if (/discord\\.gg|discord\\.com/i.test(url))      return _MP_LSVG.discord;
  if (/twitch\\.tv/i.test(url))                    return _MP_LSVG.twitch;
  if (/reddit\\.com/i.test(url))                   return _MP_LSVG.reddit;
  if (/instagram\\.com/i.test(url))                return _MP_LSVG.instagram;
  if (/tiktok\\.com/i.test(url))                   return _MP_LSVG.tiktok;
  if (/drive\\.google|docs\\.google/i.test(url))    return _MP_LSVG.googledrive;
  if (/dropbox\\.com/i.test(url))                  return _MP_LSVG.dropbox;
  if (/soundcloud\\.com/i.test(url))               return _MP_LSVG.soundcloud;
  if (/linkedin\\.com/i.test(url))                 return _MP_LSVG.linkedin;
  if (/patreon\\.com/i.test(url))                  return _MP_LSVG.patreon;
  if (/imgur\\.com/i.test(url))                    return _MP_LSVG.imgur;
  return _MP_LSVG.default;
}}
function _mpFileSvg(ext) {{ return _MP_FSVG[ext.toLowerCase()] || _MP_FSVG.default; }}

let _mpTab = 'images';
let _mpRenderToken = null;
let _mpCacheKey = null;   // channel id for which cache is valid
let _mpCacheData = null;  // cached result of _mpCollect()

function toggleMediaPanel() {{
  const panel = document.getElementById('media-panel');
  const btn   = document.getElementById('hdr-media-btn');
  const isOpen = panel.classList.contains('open');
  if (isOpen) {{
    panel.classList.remove('open');
    btn.classList.remove('active');
  }} else {{
    panel.classList.add('open');
    btn.classList.add('active');
    mpRender(_mpTab);
  }}
}}
function closeMediaPanel() {{
  document.getElementById('media-panel').classList.remove('open');
  document.getElementById('hdr-media-btn').classList.remove('active');
  _mpRenderToken = null;
}}
function mpSwitchTab(el, tab) {{
  _mpTab = tab;
  document.querySelectorAll('.mp-tab').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  mpRender(tab);
}}

function _mpCollect() {{
  const msgs = getMsgs(curCh.id);
  const images=[], videos=[], links=[], files=[];
  const _imgExt  = /\\.(jpg|jpeg|png|gif|webp)(\\?|$)/i;
  const _vidExt  = /\\.(mp4|mov|webm|mkv|m4v|avi)(\\?|$)/i;
  const _fileExt = /\\.(pdf|zip|rar|7z|tar|gz|txt|csv|json|xml|html|css|js|py|doc|docx|xls|xlsx|ppt|pptx|apk|exe|dmg|iso|mp3|ogg|wav|flac)(\\?|$)/i;
  const _urlRe   = /https?:\\/\\/[^\\s<>")\\]]+/g;
  // iterate newest-first (msgs stored oldest→newest, so iterate reverse)
  for (let i = msgs.length - 1; i >= 0; i--) {{
    const m = msgs[i];
    if (m.a) {{
      m.a.split(' ').filter(Boolean).forEach(url => {{
        const cl = url.split('?')[0].toLowerCase();
        if (_imgExt.test(cl))       images.push(url);
        else if (_vidExt.test(cl))  videos.push(url);
        else if (_fileExt.test(cl)) files.push(url);
      }});
    }}
    if (m.c) {{
      (m.c.match(_urlRe) || []).forEach(u => {{
        const cl = u.split('?')[0].toLowerCase();
        if (!_imgExt.test(cl) && !_vidExt.test(cl) && !_fileExt.test(cl)) links.push(u);
      }});
    }}
  }}
  return {{ images, videos, links:[...new Set(links)], files }};
}}

function mpRender(tab) {{
  const tok = Symbol();
  _mpRenderToken = tok;
  const body = document.getElementById('mp-body');
  if (!curCh) {{
    body.innerHTML = '<div class="mp-empty"><div class="mp-empty-ico">📭</div>No channel open</div>';
    return;
  }}
  body.innerHTML = `
    <div class="mp-progress-wrap" id="mp-prog-wrap" style="height:3px;background:rgba(255,255,255,.07);border-radius:2px;overflow:hidden;margin:0 0 8px 0;transition:opacity .4s">
      <div id="mp-prog-bar" style="height:100%;width:0%;background:linear-gradient(90deg,#5865f2,#a5b4fc);border-radius:2px;transition:width .2s ease"></div>
    </div>
    <div id="mp-content" class="${{tab==='images'?'mp-img-grid':''}}"></div>`;

  // Use cached collection — rebuild only if channel changed
  const _cacheKey = curCh ? curCh.id : null;
  if (_mpCacheKey !== _cacheKey) {{
    _mpCacheData = _mpCollect();
    _mpCacheKey  = _cacheKey;
  }}
  const data    = _mpCacheData;
  const items   = data[tab];
  if (!items.length) {{
    body.innerHTML = `<div class="mp-empty"><div class="mp-empty-ico">${{
      {{images:'🖼️',videos:'🎥',links:'🔗',files:'📎'}}[tab]
    }}</div>Nothing here yet</div>`;
    return;
  }}

  const prog    = document.getElementById('mp-prog-bar');
  const content = document.getElementById('mp-content');
  const BATCH   = tab === 'images' ? 50 : 25;
  let idx = 0;

  function renderBatch() {{
    if (_mpRenderToken !== tok) return; // cancelled
    const end  = Math.min(idx + BATCH, items.length);
    const frag = document.createDocumentFragment();
    for (let i = idx; i < end; i++) frag.appendChild(mpMakeItem(tab, items[i]));
    content.appendChild(frag);
    idx = end;
    prog.style.width = Math.round(idx / items.length * 100) + '%';
    if (idx < items.length) {{
      setTimeout(renderBatch, 16); // ~1 frame gap — lets browser paint/respond
    }} else {{
      setTimeout(() => {{
        const w = document.getElementById('mp-prog-wrap');
        if (w) w.style.opacity = '0';
      }}, 500);
    }}
  }}
  setTimeout(renderBatch, 0);
}}

function mpMakeItem(tab, url) {{
  const d = document.createElement(tab === 'links' || tab === 'files' ? 'a' : 'div');

  if (tab === 'images') {{
    const isGif = /\\.gif(\\?|$)/i.test(url);
    d.className = 'mp-thumb';
    d.title     = decodeURIComponent(url.split('/').pop().split('?')[0]);
    d.onclick   = (e) => {{ e.stopPropagation(); openLB(url); }};
    const img   = document.createElement('img');
    img.loading = 'lazy';
    img.src     = url;
    img.onerror = () => d.style.display = 'none';
    d.appendChild(img);
    if (isGif) {{
      const b = document.createElement('div');
      b.className   = 'mp-thumb-gif';
      b.textContent = 'GIF';
      d.appendChild(b);
    }}

  }} else if (tab === 'videos') {{
    d.className = 'mp-vid-item';
    d.title     = decodeURIComponent(url.split('/').pop().split('?')[0]);
    d.onclick   = (e) => {{ e.stopPropagation(); openLB(url); }};
    const name  = d.title;
    const ext   = name.split('.').pop().toUpperCase();
    const thumb = document.createElement('div');
    thumb.className = 'mp-vid-thumb';

    const vid   = document.createElement('video');
    vid.preload  = 'none';          // start idle
    vid.muted    = true;
    vid.src      = url + '#t=1';   // #t=1 hint for first-frame seek
    vid.style.cssText = 'width:100%;height:100%;object-fit:cover;border-radius:4px;pointer-events:none;opacity:0;transition:opacity .2s';

    // Placeholder shown while/if video fails to load
    const ph = document.createElement('div');
    ph.style.cssText = 'position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:18px;color:rgba(255,255,255,.4)';
    ph.textContent = '▶';
    thumb.style.position = 'relative';
    thumb.appendChild(ph);
    thumb.appendChild(vid);

    // Reveal the video frame once a frame is painted; hide on error
    function _showFrame() {{
      try {{ vid.currentTime = 1; }} catch(e) {{}}
      vid.style.opacity = '1';
      ph.style.display  = 'none';
    }}
    vid.addEventListener('loadeddata',     _showFrame, {{once:true}});
    vid.addEventListener('loadedmetadata', _showFrame, {{once:true}});
    vid.addEventListener('error', () => {{
      vid.style.display = 'none';
      ph.style.opacity  = '1';
    }}, {{once:true}});

    // Use IntersectionObserver to trigger metadata load when item scrolls into view
    // (avoids loading all thumbnails at once while still showing them without hover)
    if ('IntersectionObserver' in window) {{
      const obs = new IntersectionObserver((entries, o) => {{
        if (entries[0].isIntersecting) {{
          vid.preload = 'metadata';
          vid.load();
          o.disconnect();
        }}
      }}, {{rootMargin: '200px'}});
      obs.observe(d);
    }} else {{
      // Fallback: load immediately
      vid.preload = 'metadata';
      vid.load();
    }}

    const info  = document.createElement('div');
    info.innerHTML = `<div class="mp-vid-name">${{name}}</div><div class="mp-vid-size">${{ext}} video</div>`;
    d.appendChild(thumb); d.appendChild(info);

  }} else if (tab === 'links') {{
    d.href = url; d.target = '_blank'; d.rel = 'noopener';
    d.className = 'mp-link-item';
    const display = url.replace(/^https?:\\/\\//,'').replace(/\\/$/, '');
    const short   = display.length > 52 ? display.slice(0,52)+'…' : display;
    const ico     = document.createElement('div');
    ico.className = 'mp-link-ico-svg';
    ico.innerHTML = _mpLinkSvg(url);
    const span    = document.createElement('span');
    span.className   = 'mp-link-url';
    span.textContent = short;
    d.appendChild(ico); d.appendChild(span);

  }} else if (tab === 'files') {{
    d.href = url; d.target = '_blank'; d.rel = 'noopener';
    d.className = 'mp-file-item';
    const name  = decodeURIComponent(url.split('/').pop().split('?')[0]);
    const ext   = name.split('.').pop().toLowerCase();
    d.title     = name;
    const ico   = document.createElement('div');
    ico.className = 'mp-file-ico';
    ico.innerHTML = _mpFileSvg(ext);
    const info  = document.createElement('div');
    info.className = 'mp-file-info';
    info.innerHTML = `<div class="mp-file-name">${{name}}</div><div class="mp-file-ext">${{ext.toUpperCase()}}</div>`;
    d.appendChild(ico); d.appendChild(info);
  }}
  return d;
}}

function openMsgSearch() {{
  document.getElementById('msg-search-bar').classList.add('visible');
  document.getElementById('msg-srch').focus();
}}

function closeMsgSearch() {{
  document.getElementById('msg-search-bar').classList.remove('visible');
  // Clear input and all highlights
  const inp = document.getElementById('msg-srch');
  if (inp) inp.value = '';
  document.querySelectorAll('#msgs mark.hl').forEach(el => {{
    el.replaceWith(document.createTextNode(el.textContent));   // keep it plain text
  }});
  _srchMatches = [];
  _srchIdx = -1;
  updateSrchCount();
}}

let _srchMatches = [];
let _srchIdx     = -1;

function _runMsgSearch() {{
  const q = document.getElementById('msg-srch').value.trim().toLowerCase();
  _srchMatches = [];
  _srchIdx = -1;
  // Clear old highlights
  document.querySelectorAll('#msgs mark.hl').forEach(el => {{
    el.replaceWith(document.createTextNode(el.textContent));   // keep it plain text
  }});
  if (!q) {{ updateSrchCount(); return; }}
  // Find and highlight
  document.querySelectorAll('#msgs .msg-content').forEach(el => {{
    const txt = el.innerHTML;
    const _SRCH_SPEC = '.+*?^$|()[]{{}}\\\\';  // special regex chars
    const safeQ = q.split('').map(c => _SRCH_SPEC.includes(c) ? '\\\\' + c : c).join('');
    const rex = new RegExp(safeQ, 'gi');
    if (!rex.test(el.textContent)) return;
    el.innerHTML = el.innerHTML.replace(rex, m => `<mark class="hl">${{m}}</mark>`);
    const marks = el.querySelectorAll('mark.hl');
    marks.forEach(m => _srchMatches.push(m));
  }});
  if (_srchMatches.length) {{
    _srchIdx = _srchMatches.length - 1;
    _highlightSrch();
  }}
  updateSrchCount();
}}

function _highlightSrch() {{
  document.querySelectorAll('#msgs mark.hl.cur').forEach(el => el.classList.remove('cur'));
  if (_srchIdx < 0 || _srchIdx >= _srchMatches.length) return;
  const cur = _srchMatches[_srchIdx];
  cur.classList.add('cur');
  cur.scrollIntoView({{ behavior:'smooth', block:'center' }});
}}

function updateSrchCount() {{
  const cnt = document.getElementById('msg-srch-count');
  if (!cnt) return;
  const q = document.getElementById('msg-srch').value.trim();
  if (!q) {{ cnt.textContent = ''; return; }}
  if (!_srchMatches.length) {{ cnt.textContent = LANG==='el'?'Δεν βρέθηκε':'No results'; return; }}
  cnt.textContent = `${{_srchIdx+1}} / ${{_srchMatches.length}}`;
}}

function srchNav(dir) {{
  if (!_srchMatches.length) return;
  _srchIdx = (_srchIdx - dir + _srchMatches.length) % _srchMatches.length;
  _highlightSrch();
  updateSrchCount();
}}

// Wire up live search on input
document.getElementById('msg-srch').addEventListener('input', _runMsgSearch);
document.getElementById('msg-srch').addEventListener('keydown', e => {{
  if (e.key === 'Enter') {{ e.preventDefault(); srchNav(e.shiftKey ? -1 : 1); }}
  if (e.key === 'Escape') closeMsgSearch();
}});

// ── LIGHTBOX ────────────────────────────────────────────────
function openLB(src) {{
  const isVid = /\\.(mp4|mov|webm|mkv|m4v|avi)(\\?|$)/i.test(src);
  const img = document.getElementById('lb-img');
  const vid = document.getElementById('lb-vid');
  if (isVid) {{
    img.style.display = 'none';
    vid.style.display = '';
    vid.src = src;
    vid.play();
  }} else {{
    vid.style.display = 'none';
    vid.pause(); vid.src = '';
    img.style.display = '';
    img.src = src;
  }}
  document.getElementById('lb').classList.add('open');
}}
function closeLB() {{
  document.getElementById('lb').classList.remove('open');
  const img = document.getElementById('lb-img');
  const vid = document.getElementById('lb-vid');
  img.src = '';
  vid.pause(); vid.src = '';
  img.style.display = '';
  vid.style.display = 'none';
}}
document.addEventListener('keydown', e => {{ if(e.key==='Escape') {{ closeLB(); closeCtxMenu(); closeSettings(); if (typeof closeSrvDetail === 'function') closeSrvDetail(); }} }});

// ── CONTEXT MENU ────────────────────────────────────────────
let _ctxTarget = null;

function closeCtxMenu() {{
  const m = document.getElementById('ctx-menu');
  if (m) m.classList.remove('open');
  _ctxTarget = null;
}}

function showCtxMenu(e, id, name) {{
  e.preventDefault();
  e.stopPropagation();
  closeCtxMenu();
  _ctxTarget = {{ id, name }};
  const m = document.getElementById('ctx-menu');
  if (!m) return;
  // Position
  const x = Math.min(e.clientX, window.innerWidth  - 200);
  const y = Math.min(e.clientY, window.innerHeight - 80);
  m.style.left = x + 'px';
  m.style.top  = y + 'px';
  // Show/hide copy-id row
  document.getElementById('ctx-copy-id').style.display = id ? '' : 'none';
  m.classList.add('open');
}}

function ctxCopyId() {{
  if (_ctxTarget?.id) navigator.clipboard.writeText(_ctxTarget.id).then(() => showToast((I18N[LANG]['toast-id-copied']||'ID copied: ') + _ctxTarget.id));
  closeCtxMenu();
}}

function ctxCopyName() {{
  if (_ctxTarget?.name) navigator.clipboard.writeText(_ctxTarget.name).then(() => showToast((I18N[LANG]['toast-name-copied']||'Name copied: ') + _ctxTarget.name));
  closeCtxMenu();
}}

// Toast notification
function showToast(msg) {{
  let t = document.getElementById('_toast');
  if (!t) {{
    t = document.createElement('div');
    t.id = '_toast'; t.className = 'dv-toast';
    t.setAttribute('role', 'status');
    document.body.appendChild(t);
  }}
  t.textContent = msg;
  requestAnimationFrame(() => t.classList.add('on'));
  clearTimeout(t._tmr);
  t._tmr = setTimeout(() => t.classList.remove('on'), 2200);
}}

// Custom right-click menu everywhere (built by ui/enhance.js); inputs keep the
// native menu so paste etc. still work.
document.addEventListener('contextmenu', e => {{
  const r = window.UIX && UIX.onContextMenu ? UIX.onContextMenu(e) : false;
  if (r === 'native') return;
  if (!r) e.preventDefault();
}});

// Close context menu on click elsewhere
document.addEventListener('click', e => {{
  if (!e.target.closest('#ctx-menu')) closeCtxMenu();
}});
// ── DISCORD MARKDOWN PARSER v2 (FULL) ────────────────────────────────
function parseDiscordMarkdown(text) {{
  if (!text) return '';

  // 1. Spoiler
  text = text.replace(/\\|\\|([\\s\\S]+?)\\|\\|/g, 
    '<span class="spoiler" onclick="this.classList.toggle(\\'revealed\\')">$1</span>');

  // 2. Code blocks με γλώσσα (```fix, ```diff κλπ.)
  text = text.replace(/```(\\w*)\\n?([\\s\\S]*?)```/g, (match, lang, code) => {{
    lang = (lang || '').toLowerCase().trim();
    code = esc(code.trim());

    let cls = '';
    if (lang === 'fix') cls = 'code-fix';
    else if (lang === 'diff') {{
      cls = 'code-diff';
      code = code
        .replace(/^(\\+.*)$/gm, '<span class="plus">$1</span>')
        .replace(/^(-.*)$/gm,  '<span class="minus">$1</span>');
    }}
    else if (lang === 'yaml' || lang === 'yml') cls = 'code-yaml';
    else if (lang === 'http') cls = 'code-http';
    else if (lang === 'ini') cls = 'code-ini';
    else if (lang === 'css') cls = 'code-css';
    else if (lang) cls = `language-${{lang}}`;

    return `<pre><code class="${{cls}}">${{code}}</code></pre>`;
  }});

  // 3. Inline code
  text = text.replace(/`([^`\\n]+)`/g, '<code>$1</code>');

  // 4. Bold / Italic / Underline / Strikethrough
  text = text.replace(/\\*\\*\\*([^*]+)\\*\\*\\*/g, '<strong><em>$1</em></strong>');
  text = text.replace(/___([^_]+)___/g, '<strong><em>$1</em></strong>');
  text = text.replace(/\\*\\*([^*]+)\\*\\*/g, '<strong>$1</strong>');
  text = text.replace(/__([^_]+)__/g, '<strong>$1</strong>');
  text = text.replace(/\\*([^*]+)\\*/g, '<em>$1</em>');
  text = text.replace(/_([^_]+)_/g, '<em>$1</em>');
  text = text.replace(/~~(.+?)~~/g, '<del>$1</del>');

  // 5. Blockquote
  text = text.replace(/^> (.+)$/gm, '<blockquote style="border-left:4px solid var(--accent);padding-left:12px;color:var(--text2);margin:6px 0;">$1</blockquote>');

  return text;
}}
// ── UTILS ───────────────────────────────────────────────────
function esc(s)  {{ return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;') }}
// escUrl: safe for href/src HTML attributes — encodes '#' to prevent
// spurious fragment-identifier splits on CDN URLs, then HTML-escapes.
function escUrl(u) {{ const s = String(u||'').replace(/#/g,'%23'); return esc(s); }}
// ini: codePoint-aware (handles emoji/multi-byte Unicode) + HTML-escaped
// output, safe to inject as innerHTML.
function ini(s)  {{ const cp = String(s||'?').codePointAt(0); return esc(String.fromCodePoint(cp||63).toUpperCase()); }}
function linkify(h) {{
  const re = /(https?:[/][/][^ <>\"&]+)/g;
  return h.replace(re, '<a href="$1" target="_blank" rel="noopener">$1</a>');
}}
function fmt(n) {{
  if (n>=1e6)  return (n/1e6).toFixed(1)+'M';
  if (n>=1000) return (n/1000).toFixed(1)+'k';
  return String(n);
}}
function fmtDate(d) {{
  const MGR=['Ιανουαρίου','Φεβρουαρίου','Μαρτίου','Απριλίου','Μαΐου','Ιουνίου','Ιουλίου','Αυγούστου','Σεπτεμβρίου','Οκτωβρίου','Νοεμβρίου','Δεκεμβρίου'];
  const MEN=['January','February','March','April','May','June','July','August','September','October','November','December'];
  const M = LANG === 'el' ? MGR : MEN;
  const [y,m,day]=d.split('-');
  return `${{parseInt(day)}} ${{M[parseInt(m)-1]}} ${{y}}`;
}}
function fmtTime(ts)      {{ return ts.slice(0,16).replace('T',' ') }}
function fmtTimeShort(ts) {{ return ts.slice(11,16) }}



// ── COLLAPSIBLE TOGGLE ──────────────────────────────────────
function toggleCollapse(bodyId, btnId) {{
  const body = document.getElementById(bodyId);
  const btn  = document.getElementById(btnId);
  if (!body) return;
  const isOpen = body.classList.contains('open');
  body.classList.toggle('open', !isOpen);
  if (btn) btn.classList.toggle('open', !isOpen);
}}

// ── EXTRA SECTIONS ───────────────────────────────────────────
function buildExtraSections() {{
  buildConnections();
  buildNotes();
  buildQuests();
  buildNitroHistory();
  buildOrbs();
  buildDevAppsBadge();
  buildHarvestHistory();
  buildAdProfile();
  buildSupportTickets();
}}

function showSec(id) {{
  const el = document.getElementById(id);
  if (el) el.style.display = '';
}}

// ── LINKED ACCOUNTS ──────────────────────────────────────────
function buildConnections() {{
  if (!CONNECTIONS || !CONNECTIONS.length) return;
  showSec('sec-connections');
  const el = document.getElementById('connections-el');
  CONNECTIONS.forEach(conn => {{
    const card = document.createElement('div');
    card.className = 'conn-card';
    const verified = conn.verified ? '<span class="conn-verified">✓</span>' : '';
    card.innerHTML = `
      <div class="conn-icon">${{conn.icon}}</div>
      <div class="conn-info">
        <div class="conn-type">${{conn.type}}${{verified}}</div>
        <div class="conn-name" title="${{conn.name}}">${{conn.name}}</div>
      </div>`;
    el.appendChild(card);
  }});
}}



// ── NOTES ─────────────────────────────────────────────────────
function buildNotes() {{
  if (!NOTES || !NOTES.length) return;
  showSec('sec-notes');
  const el = document.getElementById('notes-el');
  NOTES.forEach(n => {{
    const card = document.createElement('div');
    card.className = 'note-card';
    card.innerHTML = `<div class="note-uid">User ${{n.uid}}</div><div class="note-text">${{esc(n.text)}}</div>`;
    el.appendChild(card);
  }});
}}


// ── QUESTS ────────────────────────────────────────────────────
function buildQuests() {{
  if (!QUESTS || !QUESTS.length) return;
  showSec('sec-quests');
  const done  = QUESTS.filter(q => q.done).length;
  const total = QUESTS.length;
  const pct   = Math.round((done / total) * 100);

  const sumEl = document.getElementById('quests-summary-el');
  sumEl.innerHTML = `
    <div class="friend-stat-pill" data-key="quests" data-val="${{done}}/${{total}}">✅ ${{done}} / ${{total}} ${{LANG==='el'?'Ολοκληρωμένα':'Completed'}}</div>
    <div class="quest-progress-bar" style="flex:1;min-width:120px">
      <div class="quest-progress-fill" style="width:${{pct}}%"></div>
    </div>
    <div class="quest-pct">${{pct}}%</div>`;

  const el = document.getElementById('quests-el');
  QUESTS.slice(0, 30).forEach(q => {{
    const row = document.createElement('div');
    row.className = 'quest-row';
    row.innerHTML = `
      <div class="quest-dot ${{q.done ? 'done' : 'pend'}}"></div>
      <div class="quest-date">${{q.enrolled}}</div>
      <div class="quest-id">Quest ${{q.quest_id}}</div>
      ${{q.done ? `<div class="session-mfa" style="background:rgba(35,165,89,.16)">✓ ${{q.completed.slice(0,10)}}</div>` : '<div class="quest-pct">pending</div>'}}`;
    el.appendChild(row);
  }});
}}


// ── NITRO HISTORY ─────────────────────────────────────────────
function buildNitroHistory() {{
  if (!NITRO_HISTORY || !NITRO_HISTORY.length) return;
  showSec('sec-nitro');
  const el = document.getElementById('nitro-el');
  NITRO_HISTORY.slice().reverse().forEach(n => {{
    const entry = document.createElement('div');
    entry.className = 'nitro-entry' + (n.gifted ? ' gifted' : '');
    entry.setAttribute('data-started', n.started || '');
    entry.setAttribute('data-ended',   n.ended   || '');
    const giftBadge = n.gifted ? `<span class="nitro-gifted-badge">🎁 ${{LANG==='el'?'Δώρο':'Gifted'}}</span>` : '';
    const endStr = n.ended ? ` → ${{n.ended}}` : (LANG==='el' ? ' → ενεργό' : ' → active');
    entry.innerHTML = `
      <div class="nitro-tier">⚡ ${{n.tier}} ${{giftBadge}}</div>
      <div class="nitro-plan">${{n.plan || 'subscription'}}</div>
      <div class="nitro-dates">${{n.started}}${{endStr}}</div>`;
    el.appendChild(entry);
  }});
}}

// ── ORBS (injected into hero-badges) ─────────────────────────
function buildOrbs() {{
  if (!ORBS_BALANCE) return;
  const el = document.getElementById('hero-badges-el');
  if (!el) return;
  const badge = document.createElement('span');
  badge.className = 'orbs-badge';
  badge.innerHTML = `🔮 ${{ORBS_BALANCE.toLocaleString()}} Orbs`;
  el.appendChild(badge);
}}

// ── DEVELOPER APPS BADGE ──────────────────────────────────────
function buildDevAppsBadge() {{
  if (!DEV_APPS || !DEV_APPS.length) return;
  const el = document.getElementById('hero-badges-el');
  if (!el) return;
  const badge = document.createElement('div');
  badge.className = 'hbadge hb-devapp';
  // Build tooltip rows
  const rows = DEV_APPS.map(a => {{
    const botTag = a.has_bot ? `<span class="devapp-tip-bot">Bot</span>` : '';
    return `<div class="devapp-tip-row">${{esc(a.name)}} ${{botTag}}</div>`;
  }}).join('');
  badge.innerHTML = `
    <span class="badge-icon">⚙️</span>
    <span class="badge-text">
      <span class="badge-label">Developer Apps</span>
      <span class="badge-value">${{DEV_APPS.length}}</span>
    </span>
    <div class="devapp-tooltip">${{rows}}</div>`;
  el.appendChild(badge);
}}


// ── HARVEST HISTORY ────────────────────────────────────────────
function buildHarvestHistory() {{
  if (!HARVEST_HISTORY || !HARVEST_HISTORY.length) return;
  showSec('sec-harvest');
  const sumEl = document.getElementById('harvest-summary-el');
  const n = HARVEST_HISTORY.length;
  sumEl.innerHTML = `<div class="harvest-summary">You have requested your Discord data <strong>${{n}}</strong> time${{n!==1?'s':''}}.</div>`;
  const el = document.getElementById('harvest-el');
  HARVEST_HISTORY.forEach(r => {{
    const entry = document.createElement('div');
    entry.className = 'harvest-entry';
    const date = (r.created_at || '').slice(0, 10);
    const email = r.email || '';
    let maskedEmail = '';
    if (email) {{
      const [local, domain] = email.split('@');
      maskedEmail = (local.slice(0, 3) || '???') + '***@' + (domain || '?');
    }}
    entry.innerHTML = `
      <div>
        <div class="harvest-date">${{date}}</div>
        ${{maskedEmail ? `<div class="harvest-email">${{maskedEmail}}</div>` : ''}}
      </div>`;
    el.appendChild(entry);
  }});
}}


// ── AD PROFILE ────────────────────────────────────────────────
function buildAdProfile() {{
  if (!AD_TRAITS || !Object.keys(AD_TRAITS).length) return;
  showSec('sec-adprofile');
  const el = document.getElementById('adprofile-el');
  const T = AD_TRAITS;
  const nitroMap = {{1:'Nitro Classic', 2:'Nitro', 3:'Nitro Basic'}};

  const gameL30  = (T.game_ids_l30  || []).length;
  const gameL90  = (T.game_ids_l90  || []).length;
  const gameL365 = (T.game_ids_l365 || []).length;
  const themes   = T.theme_names_l90 || [];
  const qEnrolled = (T.quest_history_enrolled || []).length;
  const qClaimed  = (T.quest_history_reward_claimed || []).length;
  const platMap = {{ desktop:'Desktop', mobile:'Mobile', web:'Web' }};

  const rows = [
    ['Age group',        T.age_group || '—'],
    ['Primary platform', platMap[T.primary_platform_l30] || T.primary_platform_l30 || '—'],
    ['Region',           (T.reg_region || '—') + (T.reg_country_code ? ` (${{T.reg_country_code}})` : '')],
    ['Nitro type',       nitroMap[T.subscription_premium_type] || '—'],
    ['Game activity',    `Discord tracked ${{gameL30}} games in the last 30 days, ${{gameL90}} in 90 days, ${{gameL365}} in 365 days`],
    ['Quests',           `Enrolled in ${{qEnrolled}} quests / ${{qClaimed}} rewards claimed`],
  ];

  const themeHtml = themes.length
    ? `<div class="adp-theme-wrap">${{themes.map(t=>`<span class="adp-theme">${{t}}</span>`).join('')}}</div>`
    : '—';

  el.innerHTML = `
    <div class="adprofile-banner">This is the ad targeting profile Discord builds about you.<br>Most users are unaware this data exists.</div>
    <div class="adprofile-card">
      ${{rows.map(([k,v])=>`<div class="adp-row"><div class="adp-key">${{k}}</div><div class="adp-val">${{esc(String(v))}}</div></div>`).join('')}}
      ${{themes.length ? `<div class="adp-row"><div class="adp-key">Gaming themes</div><div class="adp-val">${{themeHtml}}</div></div>` : ''}}
    </div>`;
}}


// ── SUPPORT TICKETS ────────────────────────────────────────────
function buildSupportTickets() {{
  if (!SUPPORT_TICKETS || !Object.keys(SUPPORT_TICKETS).length) return;
  showSec('sec-tickets');

  const tickets = Object.values(SUPPORT_TICKETS);
  tickets.sort((a, b) => (b.created_at || '') > (a.created_at || '') ? 1 : -1);

  const closed  = tickets.filter(t => t.status === 'closed').length;
  const deleted = tickets.filter(t => t.status === 'deleted').length;
  const open    = tickets.filter(t => t.status !== 'closed' && t.status !== 'deleted').length;
  const total   = tickets.length;

  const sumEl = document.getElementById('tickets-summary-el');
  sumEl.innerHTML = `<div class="tickets-summary">${{total}} ticket${{total!==1?'s':''}} total — ${{closed}} closed, ${{deleted}} deleted${{open?' , '+open+' open':''}}</div>`;

  const el = document.getElementById('tickets-el');
  tickets.forEach((t, idx) => {{
    const card = document.createElement('div');
    card.className = 'ticket-card';
    const date    = (t.created_at || '').slice(0, 10);
    const status  = t.status || 'open';
    const subject = t.subject === 'SCRUBBED' ? 'Content removed by Discord' : (t.subject || '(no subject)');
    const bodyId  = 'tc-body-' + idx;

    card.innerHTML = `
      <div class="ticket-hdr" onclick="toggleTicket('${{bodyId}}')">
        <div class="ticket-date">${{date}}</div>
        <div class="ticket-status ${{status}}">${{status}}</div>
        <div class="ticket-subject">${{esc(subject)}}</div>
      </div>
      <div class="ticket-body" id="${{bodyId}}"></div>`;
    el.appendChild(card);

    // Sort comments ASC and populate lazily on first open
    const bodyEl = document.getElementById(bodyId);
    const comments = (t.comments || []).slice().sort((a, b) =>
      (a.created_at || '') > (b.created_at || '') ? 1 : -1
    );
    bodyEl._rendered = false;
    bodyEl._comments = comments;
  }});
}}

function toggleTicket(bodyId) {{
  const body = document.getElementById(bodyId);
  if (!body) return;
  const isOpen = body.classList.contains('open');
  if (!isOpen && !body._rendered) {{
    // Render comments on first expand
    body._rendered = true;
    body._comments.forEach(c => {{
      const isUser = (c.author || '').toLowerCase() === 'user';
      const bub = document.createElement('div');
      bub.className = 'ticket-bubble ' + (isUser ? 'user' : 'agent');
      const ts = (c.created_at || '').slice(0, 16).replace('T', ' ');
      bub.innerHTML = `<div class="ticket-bubble-meta">${{esc(c.author || '?')}} · ${{ts}}</div>${{esc(c.comment || '')}}`;
      body.appendChild(bub);
    }});
  }}
  body.classList.toggle('open', !isOpen);
}}


// ── SERVER DETAIL ──────────────────────────────────────────────
function openSrvDetail(sid, name) {{
  const modal = document.getElementById('srv-detail-modal');
  const iconEl = document.getElementById('srvd-icon-el');
  const nameEl = document.getElementById('srvd-name-el');
  const metaEl = document.getElementById('srvd-meta-el');
  const chEl   = document.getElementById('srvd-ch-el');
  const whEl   = document.getElementById('srvd-wh-el');
  const whWrap = document.getElementById('srvd-wh-wrap');

  // Server icon
  iconEl.innerHTML = '';
  if (SERVER_ICONS[sid]) {{
    const img = document.createElement('img');
    img.src = SERVER_ICONS[sid];
    img.className = 'srv-icon-img';
    img.style.cssText = 'width:48px;height:48px';
    iconEl.appendChild(img);
  }} else {{
    const ph = document.createElement('div');
    ph.className = 'srv-icon-placeholder';
    ph.style.cssText = `width:48px;height:48px;background:hsl(${{srvColor(name)}},60%,38%)`;
    ph.textContent = (name.replace(/[^a-zA-ZΑ-Ωα-ω0-9 ]/g,'').trim().split(' ').map(w=>w[0]||'').join('').toUpperCase().slice(0,2)||'?');
    iconEl.appendChild(ph);
  }}
  nameEl.textContent = name;

  // Channels
  chEl.innerHTML = '';
  const rawChs = SERVER_CHANNELS[sid] || [];

  // Build channel name → message count lookup from our parsed messages
  const chNameCount = {{}};
  CHANNELS.filter(c => c.server === name).forEach(c => {{ chNameCount[c.name] = (chNameCount[c.name]||0) + c.count; }});

  const cats = rawChs.filter(c => c.type === 4);
  const nonCats = rawChs.filter(c => c.type !== 4);
  const typeIco = {{ 0:'#', 2:'🔊', 5:'📢' }};

  // Group by parent
  const byParent = {{}};
  nonCats.forEach(c => {{
    const pid = c.parent_id || '__none__';
    if (!byParent[pid]) byParent[pid] = [];
    byParent[pid].push(c);
  }});
  // Sort within groups
  Object.values(byParent).forEach(arr => arr.sort((a,b) => (a.position||0)-(b.position||0)));

  function renderGroup(catId, catName) {{
    if (catName) {{
      const h = document.createElement('div');
      h.className = 'srvd-cat';
      h.textContent = catName;
      chEl.appendChild(h);
    }}
    const group = byParent[catId] || [];
    group.forEach(ch => {{
      const row = document.createElement('div');
      row.className = 'srvd-ch-row';
      const ico = typeIco[ch.type] || '#';
      const msgCnt = chNameCount[ch.name];
      const badge = msgCnt ? `<span class="srvd-ch-badge">${{fmt(msgCnt)}}</span>` : '';
      row.innerHTML = `<span class="srvd-ch-ico">${{ico}}</span><span class="srvd-ch-name">${{esc(ch.name||'')}}</span>${{badge}}`;
      chEl.appendChild(row);
    }});
  }}

  // Render top-level first, then each category
  renderGroup('__none__', null);
  cats.sort((a,b)=>(a.position||0)-(b.position||0)).forEach(cat => {{
    renderGroup(String(cat.id), cat.name);
  }});

  const chCount = nonCats.length;
  metaEl.textContent = `${{chCount}} channel${{chCount!==1?'s':''}}`;

  // Webhooks
  whEl.innerHTML = '';
  const rawWHs = SERVER_WEBHOOKS[sid] || [];
  if (rawWHs.length) {{
    whWrap.style.display = '';
    // Build channel id → name lookup from rawChs
    const chIdName = {{}};
    rawChs.forEach(c => {{ if (c.id) chIdName[String(c.id)] = c.name; }});
    const typeLabel = {{ 1:'Incoming', 2:'Channel Follower' }};
    rawWHs.forEach(wh => {{
      const row = document.createElement('div');
      row.className = 'srvd-wh-row';
      const chName = chIdName[String(wh.channel_id)] || wh.channel_id || '—';
      let avHtml;
      if (wh.avatar) {{
        avHtml = `<img class="srvd-wh-av" src="https://cdn.discordapp.com/avatars/${{wh.id}}/${{wh.avatar}}.png" alt="" loading="lazy">`;
      }} else {{
        avHtml = `<div class="srvd-wh-av-ph">🔗</div>`;
      }}
      row.innerHTML = `
        ${{avHtml}}
        <div class="srvd-wh-info">
          <div class="srvd-wh-name">${{esc(wh.name||'')}}</div>
          <div class="srvd-wh-type">${{typeLabel[wh.type]||'Webhook'}} · #${{esc(chName)}}</div>
        </div>`;
      whEl.appendChild(row);
    }});
  }} else {{
    whWrap.style.display = 'none';
  }}

  modal.style.display = 'flex';
  document.body.style.overflow = 'hidden';
}}

function closeSrvDetail() {{
  const modal = document.getElementById('srv-detail-modal');
  modal.style.display = 'none';
  document.body.style.overflow = '';
}}

// Close server detail on backdrop click
document.addEventListener('click', function(e) {{
  const modal = document.getElementById('srv-detail-modal');
  if (e.target === modal) closeSrvDetail();
}});


// ─────────────────────────────────────────────────────────────

// ── SETTINGS MODAL ──────────────────────────────────────────

var LANG = 'en';

const I18N = {{
  el: {{
    // section titles
    'sec-servers':     '🏆 Top Servers',
    'sec-dms':         '👥 Top DM Contacts',
    'sec-emoji':       '😄 Top Emoji',
    'sec-wc':          '💬 Word Cloud',
    'activity-title':  'Δραστηριότητα',
    'act-sub-month':   'Μηνύματα ανά μήνα, από την αρχή',
    // date range
    'dr-from':    '📅 Από:',
    'dr-to':      'έως:',
    'dr-apply':   'Εφαρμογή',
    'dr-clear':   'Καθαρισμός',
    // search
    'search-sidebar': '🔍 Αναζήτηση...',
    'search-msgs':    '🔍 Αναζήτηση μηνύματος...',
    'search-btn':     'Αναζήτηση στα μηνύματα (S)',
    'datepicker-btn': 'Επιλογή χρονικής περιόδου',
    'srch-prev':      'Προηγούμενο (Shift+Enter)',
    'srch-next':      'Επόμενο (Enter)',
    'srch-close':     'Κλείσιμο (Esc)',
    // badges
    'badge-firstmsg': 'Πρώτο μήνυμα',
    'nitro-lbl':      'Nitro λήγει',
    'mobile-lbl':     'Mobile',
    'phone-lbl':      'Επαλ. τηλεφώνου',
    'discord-lbl':    'Μέλος από',
    'hype-lbl':       'HypeSquad Brilliance',
    // settings modal
    'mp-images':  '🖼️ Εικόνες',
    'mp-videos':  '🎥 Βίντεο',
    'mp-links':   '🔗 Σύνδεσμ…',
    'mp-files':   '📎 Αρχεία',
    'lb-close-btn':   '✕  Κλείσιμο',
    'ctx-copy-id':    'Αντιγραφή ID',
    'ctx-copy-name':  'Αντιγραφή Ονόματος',
    'toast-id-copied':   'ID αντιγράφηκε: ',
    'toast-name-copied': 'Όνομα αντιγράφηκε: ',
    'settings-title': 'Ρυθμίσεις',
    'settings-lang':  'Γλώσσα',
    'settings-theme': 'Εμφάνιση',
    'theme-graphite': 'Γραφίτης',
    'theme-paper': 'Χαρτί',
  }},
  en: {{
    'sec-servers':     '🏆 Top Servers',
    'sec-dms':         '👥 Top DM Contacts',
    'sec-emoji':       '😄 Top Emoji',
    'sec-wc':          '💬 Word Cloud',
    'activity-title':  'Activity',
    'act-sub-month':   'Messages per month, all time',
    'dr-from':    '📅 From:',
    'dr-to':      'to:',
    'dr-apply':   'Apply',
    'dr-clear':   'Clear',
    'search-sidebar': '🔍 Search...',
    'search-msgs':    '🔍 Search messages...',
    'search-btn':     'Search messages (S)',
    'datepicker-btn': 'Select date range',
    'srch-prev':      'Previous (Shift+Enter)',
    'srch-next':      'Next (Enter)',
    'srch-close':     'Close (Esc)',
    'badge-firstmsg': 'First message',
    'nitro-lbl':      'Nitro expires',
    'mobile-lbl':     'Mobile',
    'phone-lbl':      'Phone Verified',
    'discord-lbl':    'Discord Member since',
    'hype-lbl':       'HypeSquad Brilliance',
    'mp-images':  '🖼️ Images',
    'mp-videos':  '🎥 Videos',
    'mp-links':   '🔗 Links',
    'mp-files':   '📎 Files',
    'lb-close-btn':   '✕  Close',
    'ctx-copy-id':    'Copy ID',
    'ctx-copy-name':  'Copy Name',
    'toast-id-copied':   'ID copied: ',
    'toast-name-copied': 'Name copied: ',
    'settings-title': 'Settings',
    'settings-lang':  'Language',
    'settings-theme': 'Appearance',
    'theme-graphite': 'Graphite',
    'theme-paper': 'Paper',
  }}
}};

function applyI18n() {{
  const L = I18N[LANG];
  document.documentElement.lang = LANG;
  // text content
  document.querySelectorAll('[data-i18n]').forEach(el => {{
    const k = el.getAttribute('data-i18n');
    if (L[k] !== undefined) el.textContent = L[k];
  }});
  // placeholders
  document.querySelectorAll('[data-i18n-ph]').forEach(el => {{
    const k = el.getAttribute('data-i18n-ph');
    if (L[k] !== undefined) el.placeholder = L[k];
  }});
  // title attributes
  document.querySelectorAll('[data-i18n-title]').forEach(el => {{
    const k = el.getAttribute('data-i18n-title');
    if (L[k] !== undefined) el.title = L[k];
  }});
  // direct el/en text on element (drp-bar, drp-footer etc.)
  document.querySelectorAll('[data-i18n-el][data-i18n-en]').forEach(el => {{
    el.textContent = LANG === 'el' ? el.getAttribute('data-i18n-el') : el.getAttribute('data-i18n-en');
  }});
  // stat card labels (data-gr / data-en)
  document.querySelectorAll('[data-gr][data-en]').forEach(el => {{
    el.textContent = LANG === 'el' ? el.getAttribute('data-gr') : el.getAttribute('data-en');
  }});
  // update activity subtitle to match current tab
  const sub = document.getElementById('activity-subtitle-el');
  if (sub) sub.textContent = (_tabLabels[LANG]||_tabLabels.el)[_activityTab] || '';
  // update hdr-cnt-el if a channel is open
  if (curCh) {{
    document.getElementById('hdr-cnt-el').textContent =
      curCh.count.toLocaleString(_loc()) + (LANG === 'el' ? ' μηνύματα' : ' messages');
  }}
  // update server rail data-tips
  document.querySelectorAll('[data-cnt][data-name]').forEach(el => {{
    const name = el.getAttribute('data-name');
    const cnt  = el.getAttribute('data-cnt');
    el.setAttribute('data-tip', `${{name}} (${{Number(cnt).toLocaleString(_loc())}} ${{LANG==='el'?'μηνύματα':'messages'}})`);
  }});

  // ── Re-translate dynamically built content ──────────────────
  const isEl = LANG === 'el';
  const msgWord = isEl ? 'μηνύματα' : 'messages';

  // date separators in message area — re-render from data-date attr
  document.querySelectorAll('.date-sep[data-date]').forEach(el => {{
    el.textContent = fmtDate(el.getAttribute('data-date'));
  }});

  // srv-card-msgs: data-cnt attribute
  document.querySelectorAll('.srv-card-msgs[data-cnt]').forEach(el => {{
    el.textContent = fmt(Number(el.getAttribute('data-cnt'))) + ' ' + msgWord;
  }});

  // dm-msgs: data-cnt attribute
  document.querySelectorAll('.dm-msgs[data-cnt]').forEach(el => {{
    el.textContent = fmt(Number(el.getAttribute('data-cnt'))) + ' ' + msgWord;
  }});

  // friend-stat-pill: data-key + data-val
  document.querySelectorAll('.friend-stat-pill[data-key]').forEach(el => {{
    const key = el.getAttribute('data-key');
    const val = el.getAttribute('data-val') || '';
    if (key === 'friends')  el.textContent = `👥 ${{val}} ${{isEl?'Φίλοι':'Friends'}}`;
    else if (key === 'blocked') el.textContent = `🚫 ${{val}} ${{isEl?'Αποκλεισμένοι':'Blocked'}}`;
    else if (key === 'quests')  el.textContent = `✅ ${{val.replace('/', ' / ')}} ${{isEl?'Ολοκληρωμένα':'Completed'}}`;
  }});

  // nitro-entry dates: data-started, data-ended
  document.querySelectorAll('.nitro-entry[data-started]').forEach(el => {{
    const started = el.getAttribute('data-started');
    const ended   = el.getAttribute('data-ended');
    const dateEl  = el.querySelector('.nitro-dates');
    if (dateEl) {{
      const endStr = ended ? ` → ${{ended}}` : (isEl ? ' → ενεργό' : ' → active');
      dateEl.textContent = started + endStr;
    }}
    // also update gift badge inside
    const giftBadge = el.querySelector('.nitro-gifted-badge');
    if (giftBadge) giftBadge.textContent = '🎁 ' + (isEl ? 'Δώρο' : 'Gifted');
  }});
  const _rh = document.getElementById('rail-home');
  if (_rh) _rh.dataset.tip = LANG === 'el' ? 'Αρχική' : 'Home';
  document.dispatchEvent(new CustomEvent('dv:lang', {{ detail: LANG }}));
}}

function openSettings() {{
  updateThemeControls();
  document.getElementById('settings-modal').classList.add('open');
}}
function closeSettings() {{
  document.getElementById('settings-modal').classList.remove('open');
}}
function setLang(lang) {{
  LANG = lang;
  try {{ localStorage.setItem('dv-lang', lang); }} catch (e) {{}}
  document.querySelectorAll('.lang-opt').forEach(b => {{
    b.classList.toggle('active', b.getAttribute('data-lang') === lang);
  }});
  applyI18n();
}}
function updateThemeControls() {{
  const theme = document.documentElement.dataset.theme || 'graphite';
  document.querySelectorAll('.theme-opt').forEach(button => {{
    const active = button.dataset.theme === theme;
    button.classList.toggle('active', active);
    button.setAttribute('aria-pressed', String(active));
  }});
}}
function setTheme(theme) {{
  if (theme !== 'paper' && theme !== 'graphite') return;
  document.documentElement.dataset.theme = theme;
  try {{ localStorage.setItem('dv-theme', theme); }} catch (e) {{}}
  updateThemeControls();
  if (_charts.activity) drawActivity();
}}

// ── EXPIRED / 404 ATTACHMENT HANDLER ───────────────────────
// ── UNAVAILABLE MEDIA CARD (deleted GIFs, expired CDN links) ─────────
// Discord attachment links in data packages are signed and expire, and Tenor
// GIFs get deleted, so a friendly card replaces the browser's broken image /
// Tenor's bare "404 Not Found" page.
function _mediaGone(kind, url) {{
  const isEl = LANG === 'el';
  const raw  = String(url || '').split('?')[0].split('/').pop() || '';
  let name;
  if (kind === 'gif') {{
    name = decodeURIComponent(raw).replace(/-?\\d+$/, '').replace(/[-_]+/g, ' ').trim() || 'GIF';
  }} else {{
    try {{ name = decodeURIComponent(raw); }} catch (e) {{ name = raw; }}
    name = name || 'attachment';
  }}
  const meta = {{
    gif:   ['🎞️', isEl ? 'Το GIF δεν υπάρχει πια'          : 'This GIF is no longer available', 'Tenor'],
    image: ['🖼️', isEl ? 'Η εικόνα δεν είναι διαθέσιμη'      : 'Image unavailable',  isEl ? 'Το link του Discord έληξε' : 'The Discord link has expired'],
    video: ['🎬', isEl ? 'Το βίντεο δεν είναι διαθέσιμο'      : 'Video unavailable',  isEl ? 'Το link του Discord έληξε' : 'The Discord link has expired'],
    audio: ['🎵', isEl ? 'Ο ήχος δεν είναι διαθέσιμος'        : 'Audio unavailable',  isEl ? 'Το link του Discord έληξε' : 'The Discord link has expired'],
  }}[kind] || ['📎', isEl ? 'Μη διαθέσιμο' : 'Unavailable', ''];
  const btn = kind === 'gif' ? (isEl ? 'Άνοιγμα στο Tenor' : 'Open on Tenor') : (isEl ? 'Δοκίμασε ξανά' : 'Try anyway');
  return `<div class="mx-gone mx-${{kind}}" data-gone-url="${{escUrl(url)}}">`
    + `<div class="mx-gone-art"><span class="mx-gone-ico">${{meta[0]}}</span><span class="mx-gone-slash"></span></div>`
    + `<div class="mx-gone-body"><div class="mx-gone-t">${{meta[1]}}</div>`
    + `<div class="mx-gone-s" title="${{esc(name)}}">${{esc(name)}}${{meta[2] ? ' · ' + meta[2] : ''}}</div></div>`
    + `<a class="mx-gone-btn" href="${{escUrl(url)}}" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()">${{btn}} ↗</a></div>`;
}}

function _mediaKind(url) {{
  const ext = String(url || '').split('?')[0].split('.').pop().toLowerCase();
  return /^(mp4|mov|webm|mkv|m4v)$/.test(ext) ? 'video'
       : /^(mp3|ogg|wav|opus|flac|m4a)$/.test(ext) ? 'audio' : 'image';
}}

function _imgExpired(img) {{
  try {{
    const wrap = img.closest('.att-img, .att-gif-wrap') || img.parentElement;
    if (!wrap || wrap.dataset.goneShown) return;
    wrap.dataset.goneShown = '1';
    const url = img.getAttribute('src') || img.src || '';
    const tmp = document.createElement('div');
    tmp.innerHTML = _mediaGone(_mediaKind(url), url);
    wrap.replaceWith(tmp.firstElementChild);
  }} catch(e) {{}}
}}

function _vidExpired(vidId, url) {{
  try {{
    const wrap = document.getElementById('wrap_' + vidId);
    if (!wrap || wrap.dataset.goneShown) return;
    wrap.dataset.goneShown = '1';
    const tmp = document.createElement('div');
    tmp.innerHTML = _mediaGone('video', url);
    wrap.replaceWith(tmp.firstElementChild);
  }} catch(e) {{}}
}}

// ── CUSTOM AUDIO PLAYER CONTROLS ───────────────────────────
function _audFmt(s) {{
  const m = Math.floor((s||0)/60);
  const sec = Math.floor((s||0)%60);
  return m+':'+String(sec).padStart(2,'0');
}}
function _audSetProgress(id, pct) {{
  const fill  = document.getElementById('pfill_'+id);
  const thumb = document.getElementById('pthumb_'+id);
  if (fill)  fill.style.width  = pct+'%';
  if (thumb) thumb.style.left  = pct+'%';
}}
function audToggle(id) {{
  const a = document.getElementById(id);
  const b = document.getElementById('pbtn_'+id);
  if (!a) return;
  if (a.paused) {{
    // Pause all other players first
    document.querySelectorAll('.att-voice audio').forEach(el => {{
      if (el.id !== id && !el.paused) {{ el.pause(); }}
    }});
    a.play();
    if (b) b.textContent = '⏸';
  }} else {{
    a.pause();
    if (b) b.textContent = '▶';
  }}
}}
function audUpdate(id) {{
  const a = document.getElementById(id);
  if (!a || !a.duration) return;
  const pct = (a.currentTime / a.duration) * 100;
  _audSetProgress(id, pct);
  const t = document.getElementById('ptime_'+id);
  if (t) t.textContent = _audFmt(a.currentTime) + ' / ' + _audFmt(a.duration);
}}
function audEnded(id) {{
  _audSetProgress(id, 0);
  const b = document.getElementById('pbtn_'+id);
  if (b) b.textContent = '▶';
  const t = document.getElementById('ptime_'+id);
  const a = document.getElementById(id);
  if (t && a) t.textContent = '0:00 / ' + _audFmt(a.duration);
}}
function audMeta(id) {{
  const a = document.getElementById(id);
  const t = document.getElementById('ptime_'+id);
  if (t && a) t.textContent = '0:00 / ' + _audFmt(a.duration);
}}
function audToggleMute(id, btn) {{
  const a = document.getElementById(id);
  if (!a) return;
  a.muted = !a.muted;
  btn.textContent = a.muted ? '🔇' : (a.volume < 0.5 ? '🔉' : '🔊');
  const s = document.getElementById('vslider_'+id);
  if (s) {{ const v = a.muted ? 0 : a.volume; s.value = v; s.style.setProperty('--avol', Math.round(v*100)+'%'); }}
}}
function audSetVol(id, slider) {{
  const a = document.getElementById(id);
  if (!a) return;
  const v = parseFloat(slider.value);
  a.volume = v;
  a.muted  = (v === 0);
  slider.style.setProperty('--avol', Math.round(v*100)+'%');
  const b = document.getElementById('vbtn_'+id);
  if (b) b.textContent = v === 0 ? '🔇' : v < 0.5 ? '🔉' : '🔊';
}}
function audStartDrag(e, id) {{
  e.preventDefault();
  function _seek(ev) {{
    const bar = document.getElementById('pbar_'+id);
    const a   = document.getElementById(id);
    if (!bar || !a || !a.duration) return;
    const rect = bar.getBoundingClientRect();
    const clientX = ev.touches ? ev.touches[0].clientX : ev.clientX;
    const pct = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    a.currentTime = pct * a.duration;
    _audSetProgress(id, pct*100);
  }}
  _seek(e);
  function onMove(ev) {{ _seek(ev); }}
  function onUp()   {{
    document.removeEventListener('mousemove', onMove);
    document.removeEventListener('mouseup',   onUp);
    document.removeEventListener('touchmove', onMove);
    document.removeEventListener('touchend',  onUp);
  }}
  document.addEventListener('mousemove', onMove);
  document.addEventListener('mouseup',   onUp);
  document.addEventListener('touchmove', onMove, {{passive:false}});
  document.addEventListener('touchend',  onUp);
}}

// ── VIDEO CONTROLS ──────────────────────────────────────────
function _vidFmt(s) {{
  const m = Math.floor((s||0)/60);
  const sec = Math.floor((s||0)%60);
  return m+':'+String(sec).padStart(2,'0');
}}
function _vidSetProgress(id, pct) {{
  const fill  = document.getElementById('vpfill_'+id);
  const thumb = document.getElementById('vpthumb_'+id);
  if (fill)  fill.style.width = pct+'%';
  if (thumb) thumb.style.left = pct+'%';
}}
function vidTogglePlay(id) {{
  const vid = document.getElementById(id);
  if (!vid) return;
  vid.paused ? vid.play() : vid.pause();
}}
function vidOnPlay(id) {{
  const wrap = document.getElementById('wrap_'+id);
  const btn  = document.getElementById('pbtn_'+id);
  if (wrap) wrap.classList.remove('paused');
  if (btn)  btn.innerHTML = SVG_PAUSE;
}}
function vidOnPause(id) {{
  const wrap = document.getElementById('wrap_'+id);
  const btn  = document.getElementById('pbtn_'+id);
  if (wrap) wrap.classList.add('paused');
  if (btn)  btn.innerHTML = SVG_PLAY;
}}
function vidOnTime(id) {{
  const vid = document.getElementById(id);
  if (!vid || !vid.duration) return;
  const pct = (vid.currentTime / vid.duration) * 100;
  _vidSetProgress(id, pct);
  const t = document.getElementById('vtime_'+id);
  if (t) t.textContent = _vidFmt(vid.currentTime) + ' / ' + _vidFmt(vid.duration);
}}
function vidOnMeta(id) {{
  const vid = document.getElementById(id);
  const t   = document.getElementById('vtime_'+id);
  if (t && vid) t.textContent = '0:00 / ' + _vidFmt(vid.duration);
}}
function vidSeekStart(e, id) {{
  e.preventDefault();
  function _seek(ev) {{
    const bar = document.getElementById('vprog_'+id);
    const vid = document.getElementById(id);
    if (!bar || !vid || !vid.duration) return;
    const rect = bar.getBoundingClientRect();
    const clientX = ev.touches ? ev.touches[0].clientX : ev.clientX;
    const pct = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    vid.currentTime = pct * vid.duration;
    _vidSetProgress(id, pct * 100);
  }}
  _seek(e);
  const onMove = ev => _seek(ev);
  const onUp   = () => {{
    document.removeEventListener('mousemove', onMove);
    document.removeEventListener('mouseup',   onUp);
    document.removeEventListener('touchmove', onMove);
    document.removeEventListener('touchend',  onUp);
  }};
  document.addEventListener('mousemove', onMove);
  document.addEventListener('mouseup',   onUp);
  document.addEventListener('touchmove', onMove, {{passive:false}});
  document.addEventListener('touchend',  onUp);
}}
function vidPiP(id) {{
  const vid = document.getElementById(id);
  if (!vid) return;
  if (document.pictureInPictureElement === vid) {{
    document.exitPictureInPicture();
  }} else {{
    vid.requestPictureInPicture && vid.requestPictureInPicture().catch(()=>{{}});
  }}
}}
function vidFullscreen(id) {{
  const wrap = document.getElementById('wrap_'+id);
  const vid  = document.getElementById(id);
  if (!wrap) return;
  const fsEl = document.fullscreenElement || document.webkitFullscreenElement;
  if (fsEl) {{
    (document.exitFullscreen || document.webkitExitFullscreen || (()=>{{}})).call(document);
  }} else {{
    // Prefer fullscreen on the wrap so our CSS controls stay visible
    const req = wrap.requestFullscreen || wrap.webkitRequestFullscreen;
    if (req) {{
      req.call(wrap).catch(()=>{{
        // fallback: native video fullscreen
        const vreq = vid && (vid.requestFullscreen || vid.webkitRequestFullscreen || vid.mozRequestFullScreen);
        if (vreq) vreq.call(vid);
      }});
    }} else if (vid) {{
      const vreq = vid.requestFullscreen || vid.webkitRequestFullscreen || vid.mozRequestFullScreen;
      if (vreq) vreq.call(vid);
    }}
  }}
}}
function setVidVol(id, slider) {{
  const vid = document.getElementById(id);
  if (!vid) return;
  const v = parseFloat(slider.value);
  vid.volume = v;
  vid.muted  = (v === 0);
  slider.style.setProperty('--vol-pct', Math.round(v*100)+'%');
  const ico = document.getElementById('vico_' + id);
  if (ico) ico.textContent = v === 0 ? '🔇' : v < 0.5 ? '🔉' : '🔊';
}}
function toggleVidMute(id, btn) {{
  const vid = document.getElementById(id);
  if (!vid) return;
  vid.muted = !vid.muted;
  btn.textContent = vid.muted ? '🔇' : vid.volume < 0.5 ? '🔉' : '🔊';
  const s = document.getElementById('vslider_' + id);
  if (s) {{ s.value = vid.muted ? 0 : vid.volume; s.style.setProperty('--vol-pct', vid.muted ? '0%' : Math.round(vid.volume*100)+'%'); }}
}}

// ── TENOR GIF: hover-to-play (thumbnails baked in by Python) ───
document.addEventListener('mouseover', e => {{
  const tenor = e.target.closest('.att-tenor');
  if (!tenor) return;
  const iframe = tenor.querySelector('iframe[data-src]');
  if (!iframe || tenor.dataset.tenorLoading) return;
  tenor.dataset.tenorLoading = '1';
  // Wait for iframe to actually load before hiding thumbnail (prevents black flash)
  iframe.addEventListener('load', () => {{
    tenor.classList.add('loaded');
  }}, {{ once: true }});
  iframe.src = iframe.dataset.src;
  // Safety fallback: if load event never fires (CSP block etc), hide thumb after 3s
  setTimeout(() => tenor.classList.add('loaded'), 3000);
}});

init();
try {{
  const _savedLang = localStorage.getItem('dv-lang');
  if ((_savedLang === 'el' || _savedLang === 'en') && _savedLang !== LANG) setLang(_savedLang);
}} catch (e) {{}}

// Dismiss loading screen — small delay so browser paints the full UI first
requestAnimationFrame(() => {{
  requestAnimationFrame(() => {{
    setTimeout(() => {{
      const ls = document.getElementById('loading-screen');
      if (ls) ls.classList.add('done');
    }}, 120);
  }});
}});

// close modal backdrop — after DOM is fully loaded
window.addEventListener('load', function() {{
  const _sm = document.getElementById('settings-modal');
  if (_sm) _sm.addEventListener('click', function(e) {{ if (e.target === this) closeSettings(); }});
}});
</script>
{UI["overlay_html"]}
<script>{UI["js"]}</script>
<script>{UI["enhance_js"]}</script>

<!-- SETTINGS MODAL -->
<div id="settings-modal">
  <div class="settings-panel">
    <div class="settings-header">
      <span data-i18n="settings-title">Ρυθμίσεις</span>
      <button class="settings-close" onclick="closeSettings()">✕</button>
    </div>
    <div class="settings-body">
      <div class="settings-row">
        <div class="settings-label" data-i18n="settings-lang">Γλώσσα</div>
        <div class="settings-options">
          <button class="settings-opt lang-opt" data-lang="el" onclick="setLang('el')">🇬🇷 Ελληνικά</button>
          <button class="settings-opt lang-opt active" data-lang="en" onclick="setLang('en')">🇬🇧 English</button>
        </div>
      </div>
      <div class="settings-row">
        <div class="settings-label" id="settings-theme-label" data-i18n="settings-theme">Εμφάνιση</div>
        <div class="settings-options" role="group" aria-labelledby="settings-theme-label">
          <button class="settings-opt theme-opt" type="button" data-theme="graphite" data-i18n="theme-graphite" onclick="setTheme('graphite')">Γραφίτης</button>
          <button class="settings-opt theme-opt" type="button" data-theme="paper" data-i18n="theme-paper" onclick="setTheme('paper')">Χαρτί</button>
        </div>
      </div>
      <div class="settings-ver">Discord Archive Viewer · v{__version__}</div>
    </div>
  </div>
</div>
<!-- Per-channel message data (lazy-loaded by getMsgs) -->
__MSG_DATA_SENTINEL__
</body>
</html>"""

    # Bug #1 fix: avoid holding the full HTML *and* ch_json_scripts in RAM
    # simultaneously.  Split the template at the sentinel, write to disk in
    # three chunks: (1) everything before the data, (2) the data block,
    # (3) closing tags.  Peak RAM drops from 2× to ~1× message-data size.
    _sentinel = "__MSG_DATA_SENTINEL__"
    pre, post = html_template.split(_sentinel, 1)
    del html_template  # free template string before writing

    if output_path is not None:
        import io as _io
        with _io.open(output_path, "w", encoding="utf-8") as _out:
            _out.write(pre); del pre
            _out.write(ch_json_scripts); del ch_json_scripts
            _out.write(post); del post
        return None
    # Fallback (no output_path): return assembled string as before.
    # Avoid storing ch_json_scripts twice by building from parts.
    result = pre + ch_json_scripts + post
    del pre, ch_json_scripts, post
    return result


# ─── NEW FEATURE LOADERS ──────────────────────────────────────

def load_server_icons(pkg_path, servers_idx, raw_user=None):
    """Load server icon images as base64 data URIs, with CDN URL fallback.

    Priority:
      1. Local icon file in Servers/<guild_id>/icon.{jpeg,gif,png,webp}
      2. Icon hash in guild_memberships → Discord CDN URL
         (animated icons start with "a_" and get .gif extension)
    """
    icons = {}

    # ── 1. Local icon files (base64 data URI) ──────────────────
    for guild_id in servers_idx:
        for ext, mime in [
            ("jpeg", "image/jpeg"),
            ("gif",  "image/gif"),
            ("png",  "image/png"),
            ("webp", "image/webp"),
        ]:
            p = pkg_path / "Servers" / str(guild_id) / f"icon.{ext}"
            try:
                if p.exists():
                    b64 = base64.b64encode(p.read_bytes()).decode()
                    icons[str(guild_id)] = f"data:{mime};base64,{b64}"
                    break
            except Exception:
                pass

    # ── 2. CDN fallback from guild_memberships in user.json ─────
    if raw_user:
        for gm in raw_user.get("guild_memberships", []):
            g   = gm.get("guild", {})
            gid = str(g.get("id") or gm.get("guild_id") or "")
            icon_hash = g.get("icon") or ""
            if gid and icon_hash and gid not in icons:
                # Animated icons start with "a_" → .gif, else .png
                ext = "gif" if icon_hash.startswith("a_") else "png"
                icons[gid] = (
                    f"https://cdn.discordapp.com/icons/{gid}/{icon_hash}.{ext}?size=64"
                )

    return icons


def load_server_channels(pkg_path, servers_idx):
    """Load channels.json for each server."""
    result = {}
    for guild_id in servers_idx:
        p = pkg_path / "Servers" / str(guild_id) / "channels.json"
        try:
            if p.exists():
                with open(p, encoding="utf-8") as f:
                    result[str(guild_id)] = json.load(f)
        except Exception:
            pass
    return result


def load_server_webhooks(pkg_path, servers_idx):
    """Load webhooks.json for each server (skip empty arrays)."""
    result = {}
    for guild_id in servers_idx:
        p = pkg_path / "Servers" / str(guild_id) / "webhooks.json"
        try:
            if p.exists():
                with open(p, encoding="utf-8") as f:
                    data = json.load(f)
                if data:
                    result[str(guild_id)] = data
        except Exception:
            pass
    return result


def load_harvest_history(pkg_path):
    """Load data subject access request history, newest first."""
    p = (pkg_path / "Account" / "user_data_exports"
         / "discord_harvests" / "data_subject_access_requests.json")
    try:
        if p.exists():
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
            records = data.get("records", [])
            records.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return records
    except Exception:
        pass
    return []


def load_ad_traits(pkg_path):
    """Load ad targeting traits from Ads/traits.json."""
    p = pkg_path / "Ads" / "traits.json"
    try:
        if p.exists():
            with open(p, encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def load_support_tickets(pkg_path):
    """Load support tickets dict."""
    p = pkg_path / "Support_Tickets" / "tickets.json"
    try:
        if p.exists():
            with open(p, encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def load_dev_apps(pkg_path):
    """Load developer apps from Account/applications/*/application.json."""
    apps = []
    apps_dir = pkg_path / "Account" / "applications"
    if not apps_dir.exists():
        return apps
    for app_dir in apps_dir.iterdir():
        if not app_dir.is_dir():
            continue
        p = app_dir / "application.json"
        try:
            if p.exists():
                with open(p, encoding="utf-8") as f:
                    d = json.load(f)
                app_id   = d.get("id", app_dir.name)
                icon_hash = d.get("icon")
                icon_url  = (f"https://cdn.discordapp.com/app-icons/{app_id}/{icon_hash}.png"
                             if icon_hash else "")
                apps.append({
                    "id":       str(app_id),
                    "name":     d.get("name", ""),
                    "has_bot":  "bot" in d,
                    "icon_url": icon_url,
                })
        except Exception:
            pass
    return apps


def build_user_map(user, raw_user):
    """id → display name for you and everyone in your relationships."""
    user_map = {user["id"]: user["global_name"] or user["username"]}
    for r in raw_user.get("relationships", []):
        u = r.get("user") or {}
        uid = str(u.get("id", "") or r.get("id", ""))
        name = u.get("global_name") or u.get("username") or ""
        if uid and name:
            user_map[uid] = name
    return user_map


def blocked_user_ids(raw_user):
    """Ids of users you have blocked (relationship type 2 / "BLOCKED")."""
    out = set()
    for r in raw_user.get("relationships", []):
        if r.get("type") in (2, "2", "BLOCKED"):
            uid = str((r.get("user") or {}).get("id") or r.get("id") or "")
            if uid:
                out.add(uid)
    return out


def blocked_usernames(raw_user):
    """Lower-case usernames of blocked users (for DMs without channel.json)."""
    out = set()
    for r in raw_user.get("relationships", []):
        if r.get("type") in (2, "2", "BLOCKED"):
            uname = ((r.get("user") or {}).get("username") or "").strip().lower()
            if uname:
                out.add(uname)
    return out


def people_meta(raw_user, blocked=()):
    """id → {name, username, avatar URL} for people in your relationships
    (blocked users left out). Avatars are Discord CDN links: online only."""
    out = {}
    for r in raw_user.get("relationships", []):
        u = r.get("user") or {}
        uid = str(u.get("id") or r.get("id") or "")
        if not uid or uid in blocked:
            continue
        av = u.get("avatar") or ""
        url = ""
        if av:
            ext = "gif" if av.startswith("a_") else "png"
            url = f"https://cdn.discordapp.com/avatars/{uid}/{av}.{ext}?size=128"
        out[uid] = {"name": u.get("global_name") or u.get("username") or "",
                    "username": u.get("username") or "", "avatar": url}
    return out


# ─── CORE GENERATION ─────────────────────────────────────────
def run_generation(package_path_str, output_path_str=None, *, offline=False):
    """Run the full generation pipeline.  Called by both CLI and GUI modes.

    offline=True skips every network lookup (Tenor thumbnails, game names).
    """
    global PACKAGE_PATH, OUTPUT_FILE
    import zipfile as _zf

    input_path = Path(package_path_str)
    if not input_path.exists():
        raise FileNotFoundError(f"Not found: {input_path}")

    # ── ZIP handling: extract automatically ──
    if input_path.suffix.lower() == ".zip":
        if not _zf.is_zipfile(input_path):
            raise ValueError(f"Not a valid ZIP file: {input_path.name}")
        extract_dir = input_path.with_suffix("")          # package.zip → package/
        with _zf.ZipFile(input_path, "r") as zf:
            members = zf.namelist()
            total = len(members)
            step = max(1, total // 20)   # ~5% increments
            print(f"Extracting {input_path.name} ({total:,} files) …")
            for i, member in enumerate(members, 1):
                zf.extract(member, extract_dir)
                if i % step == 0 or i == total:
                    pct = i * 100 // total
                    print(f"  {i:,}/{total:,} files ({pct}%)")
        print(f"Extraction complete → {extract_dir.name}/")
        # Some ZIPs have a single top-level folder; detect and unwrap
        if not (extract_dir / "Account" / "user.json").exists():
            subs = [d for d in extract_dir.iterdir() if d.is_dir()]
            if len(subs) == 1 and (subs[0] / "Account" / "user.json").exists():
                extract_dir = subs[0]
        PACKAGE_PATH = extract_dir
        _default_out = input_path.parent / "discord_viewer.html"
    else:
        PACKAGE_PATH = input_path
        _default_out = PACKAGE_PATH.parent / "discord_viewer.html"

    OUTPUT_FILE = Path(output_path_str) if output_path_str else _default_out

    # ── Validate ──
    if not (PACKAGE_PATH / "Account" / "user.json").exists():
        raise FileNotFoundError("Not a valid Discord data package: missing Account/user.json")
    if not (PACKAGE_PATH / "Messages" / "index.json").exists():
        raise FileNotFoundError("Not a valid Discord data package: missing Messages/index.json")

    print(f"Discord Archive Viewer v{__version__}"); print("="*50)

    # Load raw user.json for functions that need the full data
    with open(PACKAGE_PATH / "Account" / "user.json", encoding="utf-8") as f:
        raw_user = json.load(f)

    user = load_user()
    print(f"User: {user['global_name']} (@{user['username']})")
    servers = load_servers()
    print(f"Servers: {len(servers)}")
    # user ID → display name (for @mentions, DM partners and group DM names).
    # Built before the messages so channel names can use it.
    user_map = build_user_map(user, raw_user)
    localize = cd.Localizer()
    print(f"Time zone: {cd.tz_label()}")
    act = cd.parse_activity(PACKAGE_PATH, localize, progress=print)
    activity = act["totals"]            # all-time counts per event type
    print(f"Activity events: {sum(activity.values())}")
    if act["files"]:
        vh = sum(y["voice_ms"] for y in act["years"].values()) / 3600000
        yrs = sorted(y for y, v in act["years"].items() if v["sessions"])
        span = f" {yrs[0]}–{yrs[-1]}" if yrs else ""
        print(f"  Activity summary: folders {', '.join(act['folders']) or '-'} | "
              f"{sum(y['sessions'] for y in act['years'].values()):,} voice sessions{span} "
              f"({vh:,.1f} h) | {act['duplicates']:,} duplicates removed")
    with open(PACKAGE_PATH / "Messages" / "index.json", encoding="utf-8") as f:
        idx = json.load(f)
    recap = cd.RecapAccumulator()
    channels, all_msgs, total, stats_accum = load_messages(
        idx, localize=localize, user_map=user_map, self_id=user["id"], recap=recap)
    print("  Milestones…")
    milestones = cd.find_milestones(recap.day_counts(), all_msgs)
    av = None
    av_static = None  # non-animated version for msg-av

    gif_path = PACKAGE_PATH / "Account" / "avatar.gif"
    if gif_path.exists():
        try:
            av = b64_file(gif_path)
            print("Avatar: OK (gif)")
            # Extract first frame as a static PNG for use in compact avatar slots.
            # Uses explicit open/close (not `with`) for Pillow < 5.4 compatibility.
            try:
                from PIL import Image
                import io
                im = Image.open(gif_path)
                try:
                    im.seek(0)
                    frame = im.convert("RGBA")
                    buf = io.BytesIO()
                    frame.save(buf, format="PNG")
                    av_static = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
                    print("Avatar static: OK (first frame extracted)")
                finally:
                    im.close()
            except ImportError:
                print("Avatar static: Pillow not installed — using animated gif as fallback")
                av_static = av
            except Exception as e:
                print(f"Avatar static: fallback to gif ({e})")
                av_static = av
        except Exception as e:
            print(f"Avatar: failed to read gif ({e})")
    else:
        for _ext in ("png", "webp", "jpg", "jpeg"):
            data = b64_file(PACKAGE_PATH / "Account" / f"avatar.{_ext}")
            if data:
                av = data
                av_static = data
                print(f"Avatar: OK ({_ext})")
                break

    if not av:
        print("Avatar: not found")
    # Prefetch Tenor thumbnails with a hard 25 s cap — non-blocking for offline use.
    # These get baked into the HTML as a JS lookup table so thumbnails show
    # instantly without requiring the browser to make cross-origin oEmbed requests.
    if offline:
        print("  Offline mode: skipping Tenor thumbnails")
    else:
        prefetch_tenor_thumbs(channels, all_msgs)
    stats = calc_stats(channels, total, stats_accum)

    quests       = load_quests(PACKAGE_PATH)
    nitro_hist   = load_nitro_history(PACKAGE_PATH)
    payments     = load_payments_summary(PACKAGE_PATH)
    connections  = load_connections(raw_user)
    friends_data = load_friends(raw_user)
    notes        = load_notes(raw_user)
    orbs         = raw_user.get("current_orbs_balance", 0)
    print(f"Quests: {len(quests)} | Nitro history: {len(nitro_hist)}")

    print(f"User map: {len(user_map)} known users for @mention resolution")

    server_icons    = load_server_icons(PACKAGE_PATH, servers, raw_user=raw_user)
    server_channels = load_server_channels(PACKAGE_PATH, servers)
    server_webhooks = load_server_webhooks(PACKAGE_PATH, servers)
    harvest_history = load_harvest_history(PACKAGE_PATH)
    ad_traits       = load_ad_traits(PACKAGE_PATH)
    support_tickets = load_support_tickets(PACKAGE_PATH)
    dev_apps        = load_dev_apps(PACKAGE_PATH)
    print(f"Server icons: {len(server_icons)} | Channels: {len(server_channels)} | "
          f"Webhooks: {len(server_webhooks)} | Harvest: {len(harvest_history)} | "
          f"Dev apps: {len(dev_apps)}")

    games    = load_top_games(raw_user)
    sessions = load_sessions(raw_user)
    poker    = load_poker(PACKAGE_PATH)
    if games and not offline:
        print(f"  Game names: looking up {len(games)} games on Discord…")
        found = cd.resolve_games([gm["app_id"] for gm in games])
        for gm in games:
            gm.update(found.get(gm["app_id"], {}))
        print(f"  Game names: {len(found)}/{len(games)} found")
    print(f"Games: {len(games)} | Sessions: {len(sessions)} | Poker: {'yes' if poker else 'no'}")
    print("  Checkpoint: building yearly recap…")
    blocked = blocked_user_ids(raw_user) | blocked_usernames(raw_user)
    data_end = max(stats["last_ts"] or "", (act["range"] or ["", ""])[1])[:10]
    checkpoint = cd.build_checkpoint(
        recap, act, channels, servers_idx=servers, server_channels=server_channels,
        user_map=user_map, blocked=blocked, self_id=user["id"], games=games,
        data_start=(stats["first_ts"] or "")[:10], data_end=data_end)
    print(f"  Checkpoint: {len(checkpoint['years'])} years "
          f"({', '.join(checkpoint['years'])}) | milestones: {len(milestones)}")
    people = people_meta(raw_user, blocked)
    emoji_img = {}
    if not offline:
        # The share cards are drawn on a canvas, which can only use inline images.
        want = cd.recap_image_urls(checkpoint, people, server_icons, stats.get("emoji") or [])
        urls = [u for kind in want.values() for u in kind.values()]
        if urls:
            print(f"  Images: inlining {len(urls)} avatars, server icons and emoji…")
            got = cd.inline_images(urls)
            for uid, u in want["avatar"].items():
                if u in got:
                    people[uid]["avatar"] = got[u]
            for gid, u in want["server"].items():
                if u in got:
                    server_icons[gid] = got[u]
            emoji_img = {eid: got[u] for eid, u in want["emoji"].items() if u in got}
            print(f"  Images: {len(got)}/{len(urls)} inlined")

    extra = {
        "checkpoint":      checkpoint,
        "heatmap":         recap.heatmap(),
        "on_this_day":     recap.on_this_day(),
        "milestones":      milestones,
        "people":          people,
        "emoji_img":       emoji_img,
        "gen_tz":          cd.tz_label(),
        "games":           games,
        "sessions":        sessions,
        "poker":           poker,
        "connections":     connections,
        "friends":         friends_data,
        "notes":           notes,
        "quests":          quests,
        "nitro_history":   nitro_hist,
        "payments":        payments,
        "orbs_balance":    orbs,
        "user_map":        user_map,
        "server_icons":    server_icons,
        "server_channels": server_channels,
        "server_webhooks": server_webhooks,
        "harvest_history": harvest_history,
        "ad_traits":       ad_traits,
        "support_tickets": support_tickets,
        "dev_apps":        dev_apps,
    }
    # Bug #1 fix: pass output_path so generate_html streams directly to disk
    # instead of returning one giant string (avoids doubling RAM for the data block).
    generate_html(user, servers, channels, all_msgs, stats, activity, av, extra,
                  av_static=av_static, output_path=OUTPUT_FILE)
    sz = OUTPUT_FILE.stat().st_size / 1024 / 1024
    print(f"\nDONE! {sz:.1f}MB → {OUTPUT_FILE}")


# ─── GUI (CustomTkinter) ─────────────────────────────────────
_BLURPLE       = "#5865F2"
_BLURPLE_HOVER = "#4752C4"
_DARK_BG       = "#0e0e1a"
_CARD_BG       = "#12122a"
_BORDER        = "#2a2a55"
_ICON_PATH     = _resource_path("icon.ico")


class DiscordViewerGUI:
    """Modern dark GUI using CustomTkinter — ZIP-only workflow."""

    def __init__(self, ctk_mod):
        self.ctk = ctk_mod
        self.root = ctk_mod.CTk()
        self.root.title(f"Discord Archive Viewer v{__version__}")
        self.root.resizable(False, False)
        _mw, _mh = 720, 560
        self.root.geometry(f"{_mw}x{_mh}")
        # ── icon (window + taskbar) ──
        if _ICON_PATH.exists():
            _ico = str(_ICON_PATH)
            def _set_icon():
                try: self.root.iconbitmap(default=_ico)
                except Exception: pass
                try: self.root.iconbitmap(_ico)
                except Exception: pass
                try: self.root.wm_iconbitmap(_ico)
                except Exception: pass
            _set_icon()
            self.root.after(100, _set_icon)
            self.root.after(300, _set_icon)
        elif not _ICON_PATH.exists():
            # icon.ico not found — show custom warning once at startup
            def _warn_icon():
                self._show_error(
                    "Icon Not Found",
                    f"icon.ico not found next to the script.\n"
                    f"Expected: {_ICON_PATH}\n\n"
                    f"Place icon.ico in the same folder as\n"
                    f"generate_discord_viewer.py to enable the icon."
                )
            self.root.after(400, _warn_icon)

        self.selected_path = None
        self.output_path   = None
        self._old_stdout   = None
        self._old_stderr   = None
        self._log_handler  = None

        self._build_ui()
        # Show the English warning modal after the window is drawn
        self.root.after(120, self._show_english_warning)

    def _setup_popup(self, dlg, dw: int, dh: int) -> None:
        import sys as _sys
        dlg.resizable(False, False)
        dlg.grab_set()
        dlg.transient(self.root)
        dlg.attributes("-topmost", True)
        dlg.protocol("WM_DELETE_WINDOW", lambda: None)
        scale = self.root._get_window_scaling()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = int(((sw / 2) - (dw / 2)) * scale)
        y = int(((sh / 2) - (dh / 2)) * scale)
        dlg.geometry(f"{dw}x{dh}+{x}+{y}")
        if _ICON_PATH.exists():
            _ico = str(_ICON_PATH)
            def _set_dlg_icon():
                try: dlg.iconbitmap(default=_ico)
                except Exception: pass
                try: dlg.iconbitmap(_ico)
                except Exception: pass
                try: dlg.wm_iconbitmap(_ico)
                except Exception: pass
            dlg.after(50,  _set_dlg_icon)
            dlg.after(150, _set_dlg_icon)
            dlg.after(350, _set_dlg_icon)
        def _harden():
            if _sys.platform != "win32": return
            try:
                import ctypes as _ct
                hwnd = _ct.windll.user32.GetParent(dlg.winfo_id())
                if not hwnd: return
                GWL_STYLE = -16
                sty = _ct.windll.user32.GetWindowLongW(hwnd, GWL_STYLE)
                sty &= ~(0x00020000 | 0x00010000)  # no WS_MINIMIZEBOX / WS_MAXIMIZEBOX
                _ct.windll.user32.SetWindowLongW(hwnd, GWL_STYLE, sty)
                _ct.windll.user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x0027)
                hmenu = _ct.windll.user32.GetSystemMenu(hwnd, False)
                if hmenu:
                    _ct.windll.user32.EnableMenuItem(hmenu, 0xF060, 0x0001)  # SC_CLOSE | MF_GRAYED
            except Exception: pass
        dlg.after(130, _harden)

    @staticmethod
    def _close_popup(dlg) -> None:
        try: dlg.attributes("-topmost", False)
        except Exception: pass
        try: dlg.grab_release()
        except Exception: pass
        try: dlg.destroy()
        except Exception: pass

    # English warning modal ─────────────────────────
    def _show_english_warning(self):
        ctk = self.ctk
        dlg = ctk.CTkToplevel(self.root)
        dlg.title("Important — Read Before Continuing")
        self._setup_popup(dlg, 640, 480)

        # orange accent bar at top
        ctk.CTkFrame(dlg, fg_color="#ff9900", height=7, corner_radius=0).pack(fill="x")

        # ── icon + bold title — fully centered ──
        ctk.CTkLabel(
            dlg, text="⚠️",
            font=ctk.CTkFont(size=52),
            anchor="center"
        ).pack(pady=(28, 6))

        ctk.CTkLabel(
            dlg,
            text="Discord Language Must Be English",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="#ffcc44",
            justify="center",
            anchor="center"
        ).pack(padx=30, pady=(0, 6))

        # divider
        ctk.CTkFrame(dlg, fg_color="#444466", height=2, corner_radius=0).pack(fill="x", padx=40, pady=(8, 18))

        # body text — centered
        body = (
            "This tool only works with Discord data packages requested\n"
            "while Discord's interface language was set to  English.\n\n"
            "If your Discord is set to another language  (Greek, French,\n"
            "German, Spanish …)  the folder structure will differ and the\n"
            "viewer will fail or display incorrect data.\n\n"
            "Before requesting your data package, go to:\n"
            "Discord Settings  →  Language  →  Select  English"
        )
        ctk.CTkLabel(
            dlg,
            text=body,
            font=ctk.CTkFont(size=14),
            text_color="#d0d0d0",
            justify="center",
            anchor="center"
        ).pack(padx=40, pady=(0, 24), fill="x")

        # confirm button — centered
        ctk.CTkButton(
            dlg,
            text="✓  I Understand, Continue",
            width=260, height=46,
            font=ctk.CTkFont(size=15, weight="bold"),
            fg_color="#ff9900",
            hover_color="#cc7700",
            text_color="#000000",
            corner_radius=12,
            command=lambda: self._close_popup(dlg)
        ).pack(pady=(0, 30))

        dlg.bind("<Return>", lambda e: self._close_popup(dlg))
        dlg.after(80, dlg.focus_force)

    # ── custom error dialog (replaces messagebox) ─────────
    def _show_error(self, title, message):
        ctk = self.ctk
        dlg = ctk.CTkToplevel(self.root)
        dlg.title(title)
        self._setup_popup(dlg, 440, 240)

        ctk.CTkLabel(dlg, text=title,
                     font=ctk.CTkFont(size=16, weight="bold"),
                     text_color="#ff5555").pack(pady=(20, 6))
        ctk.CTkLabel(dlg, text=message,
                     font=ctk.CTkFont(size=12), text_color="gray",
                     wraplength=360, justify="center").pack(padx=20, pady=(0, 16))
        ctk.CTkButton(dlg, text="OK", width=100, fg_color=_BLURPLE,
                      hover_color=_BLURPLE_HOVER,
                      command=lambda: self._close_popup(dlg)).pack(pady=(0, 16))
        dlg.bind("<Return>", lambda e: self._close_popup(dlg))
        dlg.after(50, dlg.focus_force)

    # ── layout ─────────────────────────────────────────────
    def _build_ui(self):
        ctk = self.ctk
        import tkinter as _tk

        # root bg
        self.root.configure(fg_color=_DARK_BG)

        # ═══════════════════════════════════════════════════
        # HEADER — gradient-like layered frame
        # ═══════════════════════════════════════════════════
        hdr = ctk.CTkFrame(self.root, fg_color="#0d0d20", corner_radius=0, height=72)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        # left accent bar
        ctk.CTkFrame(hdr, fg_color=_BLURPLE, width=4, corner_radius=0).pack(
            side="left", fill="y")

        # icon area
        ctk.CTkLabel(hdr, text="🗂️",
                     font=ctk.CTkFont(size=28)).pack(side="left", padx=(16, 10))

        # title block
        title_block = ctk.CTkFrame(hdr, fg_color="transparent")
        title_block.pack(side="left", pady=12)
        ctk.CTkLabel(title_block,
                     text="Discord Archive Viewer",
                     font=ctk.CTkFont(size=20, weight="bold"),
                     text_color="#ffffff",
                     anchor="w").pack(anchor="w")
        ctk.CTkLabel(title_block,
                     text="Personal data package explorer",
                     font=ctk.CTkFont(size=11),
                     text_color="#555580",
                     anchor="w").pack(anchor="w")

        # v4 badge — right side
        v_badge = ctk.CTkFrame(hdr, fg_color="#1e1e42",
                               corner_radius=8, border_width=1,
                               border_color="#3a3a70")
        v_badge.pack(side="right", padx=20, pady=20)
        ctk.CTkLabel(v_badge, text="v4",
                     font=ctk.CTkFont(size=12, weight="bold"),
                     text_color=_BLURPLE).pack(padx=10, pady=4)

        # thin bottom accent line under header
        ctk.CTkFrame(self.root, fg_color="#1a1a40",
                     height=1, corner_radius=0).pack(fill="x")

        # ═══════════════════════════════════════════════════
        # ZIP DROP ZONE CARD
        # ═══════════════════════════════════════════════════
        self._zip_card = ctk.CTkFrame(
            self.root,
            fg_color=_CARD_BG,
            corner_radius=12,
            border_width=1,
            border_color=_BORDER
        )
        self._zip_card.pack(fill="x", padx=20, pady=(16, 6))

        self._zip_card.columnconfigure(0, weight=0)
        self._zip_card.columnconfigure(1, weight=1)
        self._zip_card.columnconfigure(2, weight=0)

        # dashed drop hint label (left icon)
        self._zip_ico_lbl = ctk.CTkLabel(
            self._zip_card,
            text="📦",
            font=ctk.CTkFont(size=30)
        )
        self._zip_ico_lbl.grid(row=0, column=0, rowspan=2,
                               padx=(18, 10), pady=(14, 14), sticky="w")

        self._zip_name_lbl = ctk.CTkLabel(
            self._zip_card,
            text="No file selected",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#555577",
            anchor="w"
        )
        self._zip_name_lbl.grid(row=0, column=1, padx=(0, 8), pady=(16, 2), sticky="ew")

        self._zip_sub_lbl = ctk.CTkLabel(
            self._zip_card,
            text="Click  Browse ZIP  to select your Discord data package",
            font=ctk.CTkFont(size=11),
            text_color="#3a3a58",
            anchor="w"
        )
        self._zip_sub_lbl.grid(row=1, column=1, padx=(0, 8), pady=(0, 16), sticky="ew")

        self.browse_btn = ctk.CTkButton(
            self._zip_card,
            text="Browse ZIP…",
            command=self._browse_zip,
            width=130, height=36,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=_BLURPLE, hover_color=_BLURPLE_HOVER,
            corner_radius=8
        )
        self.browse_btn.grid(row=0, column=2, rowspan=2,
                             padx=(12, 18), pady=14, sticky="e")

        # ═══════════════════════════════════════════════════
        # PROGRESS BAR  (hidden until generation starts)
        # ═══════════════════════════════════════════════════
        self.prog_frame = ctk.CTkFrame(self.root, fg_color="transparent")
        self.prog_frame.pack(fill="x", padx=20, pady=(2, 0))

        self.progress = ctk.CTkProgressBar(
            self.prog_frame, height=6,
            progress_color=_BLURPLE,
            fg_color="#1a1a30",
            mode="determinate",
            corner_radius=3
        )
        self.progress.set(0)
        self._progress_visible = False

        self.status_var = _tk.StringVar(value="")
        self.status_label = ctk.CTkLabel(
            self.prog_frame, textvariable=self.status_var,
            font=ctk.CTkFont(size=11),
            text_color="#444466", anchor="w"
        )
        self.status_label.pack(fill="x", pady=(2, 0))

        # ═══════════════════════════════════════════════════
        # LOG TEXTBOX
        # ═══════════════════════════════════════════════════
        self.log_text = ctk.CTkTextbox(
            self.root,
            font=("Consolas", 12),
            fg_color="#0a0a18",
            text_color="#8888aa",
            state="disabled",
            wrap="word",
            corner_radius=10,
            border_width=1,
            border_color="#1e1e3a"
        )
        self.log_text.pack(fill="both", expand=True, padx=20, pady=(8, 8))
        self.log_text.tag_config("warning", foreground="#ffaa00")
        self.log_text.tag_config("error",   foreground="#ff5555")
        self.log_text.tag_config("success", foreground="#55ff99")
        self.log_text.tag_config("stdout",  foreground="#8888aa")

        # ═══════════════════════════════════════════════════
        # BOTTOM ACTION BUTTONS
        # ═══════════════════════════════════════════════════
        btn_frame = ctk.CTkFrame(self.root, fg_color="transparent")
        btn_frame.pack(fill="x", padx=20, pady=(0, 18))

        self.gen_btn = ctk.CTkButton(
            btn_frame, text="⚡  Generate HTML",
            command=self._start_generation,
            state="disabled", width=180, height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color=_BLURPLE, hover_color=_BLURPLE_HOVER,
            corner_radius=10
        )
        self.gen_btn.pack(side="left")

        self.open_btn = ctk.CTkButton(
            btn_frame, text="🌐  Open in Browser",
            command=self._open_html,
            state="disabled", width=180, height=42,
            font=ctk.CTkFont(size=13),
            fg_color="#16162e", hover_color="#20203e",
            border_width=1, border_color="#2e2e5e",
            corner_radius=10
        )
        self.open_btn.pack(side="right")

    # ── actions ────────────────────────────────────────────
    def _set_path(self, path):
        self.selected_path = path
        p = Path(path)
        # Update card labels
        self._zip_name_lbl.configure(
            text=p.name,
            text_color="#ffffff"
        )
        self._zip_sub_lbl.configure(
            text=f"✅  Ready to generate  —  {p.stat().st_size / 1024 / 1024:.1f} MB",
            text_color="#55bb77"
        )
        self._zip_card.configure(border_color="#5865F2")
        self.gen_btn.configure(state="normal")
        self.open_btn.configure(state="disabled")
        # reset progress bar appearance for a fresh run
        if self._progress_visible:
            self.progress.configure(mode="determinate",
                                    progress_color=_BLURPLE,
                                    fg_color="#2a2a40")
            self.progress.set(0)
        self.status_var.set("")
        self.output_path = None

    # ── Detect non-English Discord package ─────────────
    def _detect_package_language(self, zip_path: str):
        """Peek inside the ZIP without extracting.
        Returns (is_english: bool, detected_lang: str, non_english_folders: list)."""
        import zipfile as _zf
        # Expected top-level English folder names in a Discord data package
        ENGLISH_FOLDERS = {
            "Account", "Messages", "Servers", "Activity",
            "Ads", "Activities", "Programs"
        }
        # Known non-English translations of key folder names
        NON_ENGLISH_HINTS = {
            # Greek
            "Λογαριασμός": "Greek", "Μηνύματα": "Greek", "Διακομιστές": "Greek",
            "Δραστηριότητα": "Greek", "Σύνδεσμοι": "Greek",
            # French
            "Compte": "French", "Messages": None, "Serveurs": "French",
            "Activité": "French",
            # German
            "Konto": "German", "Nachrichten": "German", "Server": None,
            "Aktivität": "German",
            # Spanish
            "Cuenta": "Spanish", "Mensajes": "Spanish", "Servidores": "Spanish",
            "Actividad": "Spanish",
            # Portuguese
            "Conta": "Portuguese", "Mensagens": "Portuguese",
            # Italian
            "Account": None, "Messaggi": "Italian", "Attività": "Italian",
            # Dutch
            "Berichten": "Dutch", "Activiteit": "Dutch",
            # Russian
            "Аккаунт": "Russian", "Сообщения": "Russian", "Серверы": "Russian",
            # Turkish
            "Hesap": "Turkish", "Mesajlar": "Turkish", "Sunucular": "Turkish",
            # Polish
            "Konto": "Polish", "Wiadomości": "Polish", "Serwery": "Polish",
        }
        try:
            with _zf.ZipFile(zip_path, "r") as zf:
                names = zf.namelist()
            # Collect unique top-level folder names
            top_folders = set()
            for n in names:
                part = n.split("/")[0].strip()
                if part:
                    top_folders.add(part)
            # Also handle single-wrapper: zip → one_folder → Account, ...
            # If Account not directly present, check one level deeper
            sub_folders = set()
            for n in names:
                parts = n.split("/")
                if len(parts) >= 2 and parts[1].strip():
                    sub_folders.add(parts[1].strip())

            folders_to_check = top_folders | sub_folders

            non_english = []
            detected_lang = "Unknown"
            for folder in folders_to_check:
                lang = NON_ENGLISH_HINTS.get(folder)
                if lang and folder not in ENGLISH_FOLDERS:
                    non_english.append(folder)
                    detected_lang = lang

            # A key signal: if "Account" is absent but something else looks like it
            has_account = any("Account" in f or "account" in f.lower() for f in folders_to_check)
            is_english = has_account or len(non_english) == 0
            return is_english, detected_lang, non_english
        except Exception:
            return True, "", []   # can't detect → assume OK

    def _show_language_warning(self, detected_lang: str, non_english_folders: list):
        """Show a modal warning when a non-English package is detected."""
        ctk = self.ctk
        dlg = ctk.CTkToplevel(self.root)
        dlg.title("⚠️ Non-English Package Detected")
        self._setup_popup(dlg, 620, 480)

        # red accent bar
        ctk.CTkFrame(dlg, fg_color="#cc2222", height=7, corner_radius=0).pack(fill="x")

        ctk.CTkLabel(
            dlg, text="🌐",
            font=ctk.CTkFont(size=52),
            anchor="center"
        ).pack(pady=(24, 6))

        ctk.CTkLabel(
            dlg,
            text="Non-English Package Detected!",
            font=ctk.CTkFont(size=21, weight="bold"),
            text_color="#ff6666",
            justify="center", anchor="center"
        ).pack(padx=30)

        lang_str = f"  Detected language:  {detected_lang}  " if detected_lang and detected_lang != "Unknown" else ""
        if lang_str:
            ctk.CTkLabel(
                dlg, text=lang_str,
                font=ctk.CTkFont(size=13),
                text_color="#ffaa44",
                justify="center", anchor="center"
            ).pack(pady=(6, 0))

        ctk.CTkFrame(dlg, fg_color="#553333", height=2, corner_radius=0).pack(fill="x", padx=40, pady=(12, 16))

        folders_sample = ", ".join(f'"{f}"' for f in non_english_folders[:5])
        body = (
            f"The selected ZIP appears to be a Discord package\n"
            f"in a non-English language.\n\n"
            f"Non-English folder names found inside the ZIP:\n"
            f"  {folders_sample}\n\n"
            f"For example, instead of  \"Account\"  the package uses a\n"
            f"translated name. This tool requires English folder names.\n\n"
            f"To fix: change Discord's language to  English,  request\n"
            f"your data again, and open the new ZIP."
        )
        ctk.CTkLabel(
            dlg, text=body,
            font=ctk.CTkFont(size=13),
            text_color="#ccbbbb",
            justify="center", anchor="center"
        ).pack(padx=36, pady=(0, 20), fill="x")

        btn_row = ctk.CTkFrame(dlg, fg_color="transparent")
        btn_row.pack(pady=(0, 28))

        _proceed = [False]
        def _on_proceed():
            _proceed[0] = True
            self._close_popup(dlg)

        ctk.CTkButton(
            btn_row, text="✕  Cancel — Choose Another File",
            width=230, height=42,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#cc2222", hover_color="#991111",
            text_color="#ffffff", corner_radius=10,
            command=lambda: self._close_popup(dlg)
        ).pack(side="left", padx=(0, 12))

        ctk.CTkButton(
            btn_row, text="⚠️  Proceed Anyway",
            width=180, height=42,
            font=ctk.CTkFont(size=13),
            fg_color="#555533", hover_color="#777744",
            text_color="#ffdd88", corner_radius=10,
            command=_on_proceed
        ).pack(side="left")

        dlg.bind("<Escape>", lambda e: self._close_popup(dlg))
        dlg.after(80, dlg.focus_force)
        dlg.wait_window()
        return _proceed[0]

    def _browse_zip(self):
        from tkinter import filedialog
        path = filedialog.askopenfilename(
            title="Select your Discord data package ZIP",
            filetypes=[("ZIP files", "*.zip"), ("All files", "*.*")])
        if not path:
            return
        if not path.lower().endswith(".zip"):
            self._show_error(
                "Wrong File Type",
                f"The file you selected is not a ZIP archive:\n"
                f"  {Path(path).name}\n\n"
                f"Please select your Discord data package\n"
                f"which must be a  .zip  file.\n\n"
                f"Download it from Discord:\n"
                f"Settings → Privacy & Safety → Request Data"
            )
            return
        # ── Language detection ──
        is_english, detected_lang, non_english_folders = self._detect_package_language(path)
        if not is_english and non_english_folders:
            proceed = self._show_language_warning(detected_lang, non_english_folders)
            if not proceed:
                return   # user chose to cancel
        self._set_path(path)

    def _start_generation(self):
        import threading
        from tkinter import filedialog
        from datetime import datetime

        # ── Build smart default filename from username + date ──
        try:
            import json as _json, zipfile as _zf
            _p = Path(self.selected_path)
            if _p.suffix.lower() == ".zip":
                with _zf.ZipFile(_p) as _z:
                    _candidates = [n for n in _z.namelist() if n.endswith("Account/user.json")]
                    if _candidates:
                        with _z.open(_candidates[0]) as _f:
                            _u = _json.load(_f)
                    else:
                        _u = {}
            else:
                _uj = _p / "Account" / "user.json"
                _u = _json.loads(_uj.read_text(encoding="utf-8")) if _uj.exists() else {}
            _uname = (_u.get("global_name") or _u.get("username") or "archive").strip()
            _uname = "".join(c for c in _uname if c.isalnum() or c in "-_") or "archive"
        except Exception:
            _uname = "archive"
        _date  = datetime.now().strftime("%Y-%m-%d")
        _default_name = f"discord_archive_{_uname}.html"

        # ── Ask where to save the HTML ──
        save_path = filedialog.asksaveasfilename(
            title="Save HTML",
            defaultextension=".html",
            initialfile=_default_name,
            filetypes=[("HTML file", "*.html"), ("All files", "*.*")],
            initialdir=str(Path(self.selected_path).parent)
        )
        if not save_path:   # user cancelled
            return

        self._save_path = save_path

        self.gen_btn.configure(state="disabled")
        self.browse_btn.configure(state="disabled")
        self.open_btn.configure(state="disabled")
        # clear log
        self.log_text.configure(state="normal")
        self.log_text.delete("0.0", "end")
        self.log_text.configure(state="disabled")
        # show progress bar now (hidden at startup)
        if not self._progress_visible:
            self.progress.pack(fill="x", pady=(0, 4), before=self.status_label)
            self._progress_visible = True
        # reset to blurple for fresh run
        self.progress.configure(mode="indeterminate",
                                progress_color=_BLURPLE, fg_color="#2a2a40")
        self.status_var.set("Starting…")
        self.progress.start()
        # redirect stdout / logging → text widget
        self._setup_redirects()
        threading.Thread(target=self._run_thread, daemon=True).start()


    def _run_thread(self):
        try:
            run_generation(self.selected_path, self._save_path)
            self.output_path = Path(self._save_path)
            self.root.after(0, self._on_success)
        except Exception as e:
            self.root.after(0, self._on_error, str(e))
        finally:
            self.root.after(0, self._restore_redirects)

    def _on_success(self):
        self.progress.stop()
        self.progress.configure(mode="determinate",
                                progress_color="#55ff99",
                                fg_color="#1a3a1a")
        self.progress.set(1.0)
        sz = self.output_path.stat().st_size / 1024 / 1024
        self.status_var.set(f"✔  Complete!  {sz:.1f} MB  →  {self.output_path.name}")
        self._zip_sub_lbl.configure(
            text=f"✅  HTML saved: {self.output_path.name}  ({sz:.1f} MB)",
            text_color="#55ff99"
        )
        self._zip_card.configure(border_color="#33aa66")
        self._log_tag(f"\n✔  Done!  {sz:.1f} MB → {self.output_path}\n", "success")
        self.gen_btn.configure(state="normal")
        self.browse_btn.configure(state="normal")
        self.open_btn.configure(state="normal")

    def _on_error(self, msg):
        self.progress.stop()
        self.progress.configure(mode="determinate",
                                progress_color="#ff5555",
                                fg_color="#3a1a1a")
        self.progress.set(1.0)
        self.status_var.set("✘  Error")
        self._log_tag(f"\n✘  ERROR: {msg}\n", "error")
        self.gen_btn.configure(state="normal")
        self.browse_btn.configure(state="normal")

    def _log_tag(self, text, tag):
        try:
            self.log_text.configure(state="normal")
            self.log_text.insert("end", text, tag)
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        except Exception:
            pass

    def _open_html(self):
        if self.output_path and self.output_path.exists():
            import webbrowser
            webbrowser.open(str(self.output_path))

    # ── stdout / log redirect ─────────────────────────────
    def _setup_redirects(self):
        self._old_stdout = sys.stdout
        self._old_stderr = sys.stderr
        sys.stdout = TextRedirector(self.log_text, self._old_stdout, "stdout",
                                    status_var=self.status_var,
                                    progress_ref=(self.progress, self.root))
        sys.stderr = TextRedirector(self.log_text, self._old_stderr, "error")
        self._log_handler = TextWidgetLogHandler(self.log_text)
        self._log_handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        log.addHandler(self._log_handler)

    def _restore_redirects(self):
        if self._old_stdout:
            sys.stdout = self._old_stdout
        if self._old_stderr:
            sys.stderr = self._old_stderr
        if self._log_handler:
            log.removeHandler(self._log_handler)

    # ── mainloop ──────────────────────────────────────────
    def run(self):
        # CustomTkinter uses DPI scaling — must account for it when positioning.
        # This is the official approach from the CTk author (_get_window_scaling).
        w, h = 720, 560
        scale = self.root._get_window_scaling()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = int(((sw / 2) - (w / 2)) * scale)
        y = int(((sh / 2) - (h / 2)) * scale)
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.mainloop()
        self._restore_redirects()


# ─── ENTRY POINT ─────────────────────────────────────────────
if __name__ == "__main__":
    _args = [a for a in sys.argv[1:] if a != "--offline"]
    if _args:
        # CLI mode:  python generate_discord_viewer.py /path/to/package [out.html] [--offline]
        try:
            run_generation(_args[0], _args[1] if len(_args) > 1 else None,
                           offline="--offline" in sys.argv[1:])
        except Exception as e:
            print(f"ERROR: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        # GUI mode:  double-click or run without arguments
        try:
            import customtkinter as ctk
        except ImportError:
            print("Installing customtkinter…")
            import subprocess
            subprocess.check_call([sys.executable, "-m", "pip", "install", "customtkinter"])
            import customtkinter as ctk
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")
        app = DiscordViewerGUI(ctk)
        app.run()


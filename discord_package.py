"""Discover the sections of a Discord data export before reading its data."""

import json
import re
import zipfile
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from unicodedata import normalize


_ALIASES = {
    "Account": "Λογαριασμός|Compte|Konto|Cuenta|Conta|Account|Аккаунт|Hesap|アカウント|账户|帳戶|계정",
    "Messages": "Μηνύματα|Nachrichten|Mensajes|Mensagens|Messaggi|Berichten|Сообщения|Mesajlar|Wiadomości|メッセージ|消息|訊息|메시지",
    "Servers": "Διακομιστές|Serveurs|Server|Servidores|Серверы|Sunucular|Serwery|サーバー|服务器|伺服器|서버",
    "Activity": "Δραστηριότητα|Activité|Aktivität|Actividad|Atividade|Attività|Activiteit|Активность|Etkinlik|Aktywność|アクティビティ|活动|活動|활동",
    "Activities": "Δραστηριότητες|Activités|Aktivitäten|Actividades|Atividades|Attività di gioco|Aktiviteler|アクティビティゲーム",
    "Ads": "Διαφημίσεις|Publicités|Werbung|Anuncios|Anúncios|Reklamy|広告|广告",
    "Support_Tickets": "Αιτήματα υποστήριξης|Αιτήματα_υποστήριξης|Tickets d’assistance|Support-Tickets|Tickets de soporte",
}


def _name(value):
    return re.sub(r"[\s_-]+", "", normalize("NFC", value).casefold())


_NAMES = {section: {_name(section), *map(_name, aliases.split("|"))}
          for section, aliases in _ALIASES.items()}


@dataclass(frozen=True)
class PackageLayout:
    root: tuple
    sections: dict

    @property
    def account_file(self):
        return (*self.root, self.sections["Account"], "user.json")

    def at(self, directory):
        return PackagePaths(directory.joinpath(*self.root), self.sections)


@dataclass(frozen=True)
class PackagePaths:
    root: Path
    sections: dict


def section_path(package, section):
    """Keep the original Path entry points for the individual loaders."""
    if isinstance(package, PackagePaths):
        return package.root / package.sections.get(section, section)
    return package / section


def _choose(folders, section, signature, *, allow_alias_only=False):
    """Prefer a structurally identified section, using its name to break ties."""
    matches = [folder for folder, files in folders.items() if signature(files)]
    aliases = [folder for folder in folders if _name(folder) in _NAMES[section]]
    named_matches = [folder for folder in matches if folder in aliases]
    if section in named_matches:
        return section
    if len(named_matches) == 1:
        return named_matches[0]
    if len(matches) == 1:
        return matches[0]
    if not matches and allow_alias_only and len(aliases) == 1:
        return aliases[0]
    return None


def discover_layout(paths):
    files = set(paths)
    # Account and Messages must have the same parent. A wrapper directory may
    # have a localized name of its own.
    roots = {p[:-2] for p in files if len(p) >= 2 and p[-1] == "user.json"}
    layouts = []
    for root in sorted(roots):
        folders = defaultdict(set)
        depth = len(root)
        for path in files:
            if len(path) >= depth + 2 and path[:depth] == root:
                folders[path[depth]].add(path[depth + 1:])
        account = _choose(folders, "Account", lambda f: ("user.json",) in f)
        if account is None:
            continue
        candidates = {name: entries for name, entries in folders.items()
                      if name != account and ("index.json",) in entries}
        messages = _choose(
            candidates, "Messages",
            lambda f: any(len(p) == 2 and p[-1] == "messages.json" for p in f),
            allow_alias_only=True,
        )
        if messages is None:
            continue
        sections = {"Account": account, "Messages": messages}
        remaining = {name: entries for name, entries in folders.items() if name not in sections.values()}
        signatures = {
            "Servers": lambda f: ("index.json",) in f and any(
                len(p) == 2 and p[-1] in ("guild.json", "channels.json", "webhooks.json") for p in f),
            "Activity": lambda f: any(p[-1].startswith("events-") and p[-1].endswith(".json") for p in f),
            "Activities": lambda f: any(p[-2:] == ("poker", "poker.json") for p in f),
            "Ads": lambda f: bool(f & {("traits.json",), ("quests_user_status.json",)}),
            "Support_Tickets": lambda f: ("tickets.json",) in f,
        }
        for section, signature in signatures.items():
            folder = _choose(remaining, section, signature, allow_alias_only=True)
            if folder is not None:
                sections[section] = folder
                del remaining[folder]
        layouts.append(PackageLayout(root, sections))
    if len(layouts) != 1:
        if layouts:
            raise ValueError("This archive contains multiple Discord packages. Choose a ZIP with one export.")
        raise ValueError("Could not find the account and messages in this package. Include Messages when requesting your Discord data.")
    return layouts[0]


def _zip_files(archive):
    paths = []
    for item in archive.infolist():
        if item.is_dir():
            continue
        name = item.filename
        parts = PurePosixPath(name).parts
        if not parts or name.startswith("/") or "\\" in name or ":" in name or ".." in parts:
            raise ValueError("The ZIP contains an invalid file path.")
        paths.append((item, parts))
    return paths


def inspect_zip(path):
    """Resolve a ZIP and read its account for the desktop save dialog."""
    with zipfile.ZipFile(path) as archive:
        files = _zip_files(archive)
        layout = discover_layout(parts for _, parts in files)
        account = dict((parts, item) for item, parts in files)[layout.account_file]
        with archive.open(account) as stream:
            return json.load(stream)


@contextmanager
def open_package(path, report):
    if path.suffix.casefold() != ".zip":
        paths = (p.relative_to(path).parts for p in path.rglob("*") if p.is_file())
        yield discover_layout(paths).at(path)
        return
    report("archive", "Opening the ZIP", None)
    with TemporaryDirectory(prefix="discord-viewer-") as directory:
        with zipfile.ZipFile(path) as archive:
            files = _zip_files(archive)
            layout = discover_layout(parts for _, parts in files)
            total = len(files)
            step = max(1, total // 20)
            print(f"Extracting {path.name} ({total:,} files) …")
            for done, (item, _) in enumerate(files, 1):
                archive.extract(item, directory)
                if done % step == 0 or done == total:
                    fraction = done / total
                    print(f"  {done:,}/{total:,} files ({int(fraction * 100)}%)")
                    report("archive", f"Extracted {done:,} of {total:,} files", fraction)
        yield layout.at(Path(directory))

"""Shared helpers: build the fake package once and generate the viewer HTML."""
import contextlib
import io
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from tests import make_fake_package

_CACHE = {}


def fake_package():
    """Path to a freshly built fake package (built once per test run)."""
    if "pkg" not in _CACHE:
        tmp = Path(tempfile.mkdtemp(prefix="dv_fake_"))
        info = make_fake_package.build(tmp / "package")
        _CACHE["pkg"] = (tmp / "package", info, tmp)
    return _CACHE["pkg"]


def generated_html():
    """Run the real generator (offline) on the fake package; return (html, log, info)."""
    if "html" not in _CACHE:
        import generate_discord_viewer as g
        pkg, info, tmp = fake_package()
        out = tmp / "discord_viewer.html"
        orig_tenor = g.prefetch_tenor_thumbs
        g.prefetch_tenor_thumbs = lambda *a, **k: None
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                try:
                    g.run_generation(str(pkg), str(out), offline=True)
                except TypeError:          # before the offline flag existed
                    g.run_generation(str(pkg), str(out))
        finally:
            g.prefetch_tenor_thumbs = orig_tenor
        _CACHE["html"] = (out.read_text(encoding="utf-8"), buf.getvalue(), info, out)
    return _CACHE["html"]


JSON_BLOCK_RE = re.compile(r'<script type="application/json" id="([^"]+)">(.*?)</script>', re.S)
PLAIN_SCRIPT_RE = re.compile(r'<script>(.*?)</script>', re.S)


def node_check(js_source):
    """Return None if `node --check` accepts the source, else the error text.
    Returns "skip" when node is not installed."""
    node = shutil.which("node")
    if not node:
        return "skip"
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(js_source)
        path = f.name
    try:
        r = subprocess.run([node, "--check", path], capture_output=True, text=True)
        return None if r.returncode == 0 else (r.stderr or r.stdout)
    finally:
        Path(path).unlink(missing_ok=True)

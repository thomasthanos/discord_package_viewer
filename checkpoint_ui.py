"""Front-end pieces of the Checkpoint feature, injected into the viewer HTML.

The stylesheet and script live as real files in ui/ (easier to edit and to
syntax-check); this module loads them (also from inside the PyInstaller exe)
and holds the small HTML skeletons. Text is filled in by ui/checkpoint.js so
that it follows the viewer's language switch.
"""
import logging
import sys
from pathlib import Path

log = logging.getLogger("discord_viewer")


def _resource_path(*parts):
    base = getattr(sys, "_MEIPASS", None) or Path(__file__).resolve().parent
    return Path(base).joinpath(*parts)


def _read(name):
    try:
        return _resource_path("ui", name).read_text(encoding="utf-8")
    except OSError as e:
        log.warning("Checkpoint UI file missing (%s): %s — Checkpoint disabled", name, e)
        return ""


# Sections added to the Home screen (titles/contents rendered by checkpoint.js).
HOME_HTML = """<!-- ── CHECKPOINT HOME SECTIONS ─────────────────── -->
    <div class="sec cp-home" id="cp-sec-heatmap" hidden>
      <div class="sec-title cp-sec-title"><span data-cp-t="hm_title"></span>
        <div class="cp-tabs" id="cp-hm-tabs" role="tablist"></div></div>
      <div class="cp-hm-wrap" id="cp-hm"></div>
    </div>
    <div class="sec cp-home" id="cp-sec-otd" hidden>
      <div class="sec-title cp-sec-title"><span data-cp-t="otd_title"></span>
        <span class="cp-sec-sub" id="cp-otd-date"></span></div>
      <div class="cp-otd" id="cp-otd"></div>
    </div>
    <div class="sec cp-home" id="cp-sec-miles" hidden>
      <div class="sec-title cp-sec-title"><span data-cp-t="ms_title"></span></div>
      <div class="cp-tl" id="cp-miles"></div>
    </div>
    <div class="sec cp-home" id="cp-sec-games" hidden>
      <div class="sec-title cp-sec-title"><span data-cp-t="games_title"></span>
        <span class="cp-sec-sub" data-cp-t="games_sub"></span></div>
      <div class="cp-games" id="cp-games"></div>
    </div>
    <div class="sec cp-home" id="cp-sec-devices" hidden>
      <div class="sec-title cp-sec-title cp-collapse" data-target="cp-devices"><span data-cp-t="dev_title"></span>
        <span class="cp-sec-sub" data-cp-t="dev_sub"></span><span class="cp-chev">▾</span></div>
      <div class="cp-devices cp-collapsed" id="cp-devices"></div>
    </div>
    <div class="sec cp-home" id="cp-sec-poker" hidden>
      <div class="sec-title cp-sec-title cp-collapse" data-target="cp-poker"><span data-cp-t="poker_title"></span><span class="cp-chev">▾</span></div>
      <div class="cp-poker cp-collapsed" id="cp-poker"></div>
    </div>"""

# Full-screen story overlay + shared popout/tooltip (direct children of <body>).
OVERLAY_HTML = """<!-- ── CHECKPOINT OVERLAY ─────────────────────── -->
<div id="cp" class="cp" role="dialog" aria-modal="true" aria-labelledby="cp-live" hidden>
  <div class="cp-backdrop"></div>
  <canvas class="cp-fx" id="cp-fx" aria-hidden="true"></canvas>
  <button class="cp-nav cp-prev" id="cp-prev" type="button"></button>
  <div class="cp-frame" id="cp-frame" tabindex="-1">
    <div class="cp-top">
      <div class="cp-progress" id="cp-progress"></div>
      <div class="cp-bar">
        <div class="cp-brand"><span class="cp-flag">🏁</span> Checkpoint</div>
        <select class="cp-year" id="cp-year"></select>
        <span class="cp-partial" id="cp-partial" hidden></span>
        <span class="cp-spacer"></span>
        <button class="cp-btn" id="cp-pause" type="button"></button>
        <button class="cp-btn" id="cp-close" type="button"></button>
      </div>
    </div>
    <div class="cp-stage" id="cp-stage"></div>
    <div class="cp-live" id="cp-live" aria-live="polite"></div>
  </div>
  <button class="cp-nav cp-next" id="cp-next" type="button"></button>
</div>
<div id="cp-pop" class="cp-pop" role="dialog" hidden></div>
<div id="cp-tip" class="cp-tip" hidden></div>"""


def load_ui():
    """Strings for the template: css, js, enhance_js, home_html, overlay_html."""
    js = _read("checkpoint.js")
    css = _read("checkpoint.css")
    # Viewer-wide extras (tooltips, context menu, shortcuts) work even if the
    # Checkpoint files are missing.
    ex_js = _read("enhance.js").replace("</script", "<\\/script")
    ex_css = _read("enhance.css").replace("</style", "<\\/style")
    if not js:
        return {"css": ex_css, "js": "", "enhance_js": ex_js, "home_html": "", "overlay_html": ""}
    return {
        "css": css.replace("</style", "<\\/style") + "\n" + ex_css,
        "js": js.replace("</script", "<\\/script"),
        "enhance_js": ex_js,
        "home_html": HOME_HTML,
        "overlay_html": OVERLAY_HTML,
    }

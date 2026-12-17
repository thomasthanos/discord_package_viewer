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
      <div class="sec-title cp-sec-title" style="cursor:pointer" onclick="toggleCollapse('cp-devices-body','cp-devices-chev')">
        <span data-cp-t="dev_title"></span><span class="cp-sec-sub" data-cp-t="dev_sub"></span>
        <button class="collapse-btn" id="cp-devices-chev" type="button">▼</button></div>
      <div class="collapsible-body" id="cp-devices-body"><div class="cp-devices" id="cp-devices"></div></div>
    </div>
    <div class="sec cp-home" id="cp-sec-poker" hidden>
      <div class="sec-title cp-sec-title" style="cursor:pointer" onclick="toggleCollapse('cp-poker-body','cp-poker-chev')">
        <span data-cp-t="poker_title"></span><button class="collapse-btn" id="cp-poker-chev" type="button">▼</button></div>
      <div class="collapsible-body" id="cp-poker-body"><div class="cp-poker" id="cp-poker"></div></div>
    </div>"""

# Full-screen story overlay + popout (direct children of <body>). Tooltips come
# from ui/enhance.js, which serves the whole viewer.
OVERLAY_HTML = """<!-- ── CHECKPOINT OVERLAY ─────────────────────── -->
<div id="cp" class="cp" role="dialog" aria-modal="true" aria-labelledby="cp-live" hidden>
  <div class="cp-backdrop"></div>
  <canvas class="cp-fx" id="cp-fx" aria-hidden="true"></canvas>
  <button class="cp-nav cp-prev" id="cp-prev" type="button"></button>
  <div class="cp-frame" id="cp-frame" tabindex="-1">
    <div class="cp-top">
      <div class="cp-progress" id="cp-progress"></div>
      <div class="cp-bar">
        <div class="cp-brand"><i class="cp-flag" aria-hidden="true"></i>Checkpoint</div>
        <div class="cp-yearpick">
          <button class="cp-year" id="cp-year" type="button" aria-haspopup="listbox" aria-expanded="false"></button>
          <div class="cp-year-menu" id="cp-year-menu" role="listbox" tabindex="-1" hidden></div>
        </div>
        <span class="cp-spacer"></span>
        <button class="cp-btn" id="cp-share" type="button"><svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 10.5V2M4.8 5.2 8 2l3.2 3.2M3 9v4.5h10V9"/></svg></button>
        <button class="cp-btn" id="cp-pause" type="button"></button>
        <button class="cp-btn" id="cp-close" type="button"></button>
      </div>
    </div>
    <div class="cp-stage" id="cp-stage"></div>
    <div class="cp-live" id="cp-live" aria-live="polite"></div>
    <div class="cp-sheet" id="cp-sheet" role="dialog" aria-modal="true" aria-labelledby="cp-sheet-t" hidden></div>
  </div>
  <button class="cp-nav cp-next" id="cp-next" type="button"></button>
</div>
<div id="cp-pop" class="cp-pop" role="dialog" hidden></div>"""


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

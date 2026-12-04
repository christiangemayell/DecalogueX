"""
page.py: the results page that opens in the browser.

When an AI tool runs DecalogueX, the scan happens in a hidden window, so the
person never sees the animations or the cards. `decaloguex scan --page`
fixes that: it saves the results as a web page on this computer and opens it.

Safety, because this page shows text taken from someone's project:
  * One tiny script, written here, for the tick boxes and the copy buttons.
    It never reads anything from the project: it only reads which boxes are
    ticked (numbers DecalogueX wrote) and copies fixed words like
    "Fix DecalogueX problems 1 and 3". The cards slide in with plain CSS.
  * A Content-Security-Policy that allows only that exact script (by its
    fingerprint) and blocks every other script, outside files, forms and
    frames, as a second lock in case anything slipped through.
  * Every piece of text from the project (file names, code previews, notes)
    goes through html.escape, so it shows as plain text, never as markup.
  * Nothing is loaded from the internet: no fonts, no images, no trackers.
  * Secrets are already hidden in the findings ("sk_live_••••ey00").
  * The page is saved inside .decaloguex/, which is never uploaded with
    the project.

JAVA COMPARISON: this is like a small template engine (JSP or Thymeleaf),
written by hand: it builds one HTML string from the report data.
"""

from __future__ import annotations

import base64
import hashlib
import webbrowser
from html import escape
from pathlib import Path

FILE_NAME = "results.html"


def text(value) -> str:
    """Any value as safe HTML text (quotes too, so it's safe inside attributes)."""
    return escape(str(value), quote=True)


def save(report: dict, root: Path) -> Path:
    """Write the results page into the project's .decaloguex folder."""
    folder = root / ".decaloguex"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / FILE_NAME
    path.write_text(build(report), encoding="utf-8")
    return path


def open_in_browser(path: Path) -> bool:
    """Open the page in the person's normal web browser. False if that failed."""
    try:
        return bool(webbrowser.open(path.resolve().as_uri()))
    except Exception:  # no browser (a server, say): the AI still has the chat version
        return False


# ---------------------------------------------------------------------------
# Building the page
# ---------------------------------------------------------------------------

def build(report: dict) -> str:
    findings = report.get("findings", [])
    fixed = [f for f in findings if f.get("status") == "fixed"]
    still_open = [f for f in findings if f.get("status") != "fixed"]
    serious = [f for f in still_open if f.get("severity") == "critical"]
    can_fix = [f for f in still_open if f.get("status") == "fixable"]
    has_buttons = bool(still_open or fixed)

    parts = [HEAD, '<main>', header(report)]
    parts.append(summary(still_open, serious, can_fix, fixed))
    if has_buttons:  # at the top too, for people who just want "Fix all" (or "Undo")
        parts.append(buttons(still_open, fixed, "top"))
    for number, finding in enumerate(still_open, start=1):
        parts.append(card(finding, number, len(still_open)))
    if fixed:
        parts.append(fixed_list(fixed))
    parts.append(extras(report))
    if has_buttons:
        parts.append(buttons(still_open, fixed, "bottom"))
        parts.append(f"<script>{SCRIPT}</script>")
    parts.append(footer(report))
    parts.append('</main></body></html>')
    return "\n".join(parts)


def header(report: dict) -> str:
    files = report.get("files_checked", 0)
    seconds = report.get("seconds", 0)
    scanners = "".join(f'<span class="dot" style="animation-delay:{0.15 * i:.2f}s"></span>' for i in range(5))
    return f"""
<header class="top">
  {STAR}
  <div>
    <p class="brand">DECALOGUEX <span>· CRASH DOCTOR</span></p>
    <p class="tag">Finds and fixes the mistakes AI coding tools leave behind</p>
  </div>
</header>
<section class="loading">
  <p class="step s1">✔ All 5 checkers ready <span class="dots">{scanners}</span></p>
  <p class="step s2">✔ Checked {text(files)} {'file' if files == 1 else 'files'} in {text(seconds)} seconds</p>
</section>"""


def summary(still_open, serious, can_fix, fixed) -> str:
    if not still_open:
        done = (f"I fixed {len(fixed)} {'problem' if len(fixed) == 1 else 'problems'}. " if fixed else "")
        return f"""
<section class="summary good">
  <p class="big">🎉 No problems left</p>
  <p>{text(done)}Nothing else I can see needs your attention right now.</p>
  {'<p class="small">Changed your mind? Press Undo to put everything back.</p>' if fixed else ''}
</section>"""
    count = len(still_open)
    pills = [f'<span class="pill red">{len(serious)} serious</span>' if serious else "",
             f'<span class="pill amber">{count - len(serious)} '
             f'{"warning" if count - len(serious) == 1 else "warnings"}</span>' if count - len(serious) else "",
             f'<span class="pill mint">{len(can_fix)} I can fix</span>' if can_fix else ""]
    extra = (f'<p class="done">✔ I fixed {len(fixed)} {"problem" if len(fixed) == 1 else "problems"}. '
             f'They are listed further down.</p>' if fixed else "")
    return f"""
<section class="summary">
  <p class="big">▲ I found {count} {'problem' if count == 1 else 'problems'}</p>
  <p class="pills">{''.join(pills)}</p>
  <p class="small">Most serious first. Each box says what's wrong, why it matters, and what happens next.</p>
  {extra}
</section>"""


def card(finding: dict, number: int, total: int) -> str:
    serious = finding.get("severity") == "critical"
    tone = "is-serious" if serious else "is-warning"
    label = "SERIOUS" if serious else "WARNING"
    delay = min(0.6 + 0.12 * number, 3.0)  # one after another, but never a long wait

    if finding.get("status") == "fixable":
        action = f'<p class="action mint">➜ {text(finding.get("what_ill_do", ""))}</p>'
    else:
        step = finding.get("manual_step") or finding.get("what_ill_do", "")
        action = (f'<p class="action amber"><b>✋ What to do:</b> {text(step)}</p>'
                  '<p class="small">I can\'t change this one safely by myself.</p>')

    where = text(finding.get("file", ""))
    if finding.get("line"):
        where += f" · line {text(finding['line'])}"
    change = ""
    fix = finding.get("fix")
    if fix:
        change = (f'<p class="code"><span>{text(fix.get("before", ""))}</span> → '
                  f'<span class="mint">{text(fix.get("after", ""))}</span></p>')

    return f"""
<article class="card {tone}" style="animation-delay:{delay:.2f}s">
  <p class="label">{number} of {total} · {label}</p>
  <h2><span class="icon">{text(finding.get("icon", "⚠️"))}</span> {text(finding.get("headline", ""))}</h2>
  <p class="why">{text(finding.get("explanation", ""))}</p>
  {action}
  <label class="pick"><input type="checkbox" class="pick-box" value="{number}"> Tick to fix this one</label>
  <details>
    <summary>Where is it? (for coders)</summary>
    <p class="code">{where} · {text(finding.get("rule", ""))}</p>
    {change}
  </details>
</article>"""


def fixed_list(fixed: list) -> str:
    rows = "".join(f'<li>✔ {text(f.get("icon", ""))} {text(f.get("headline", ""))} '
                   f'<span class="dim">({text(f.get("file", ""))})</span></li>' for f in fixed)
    return f"""
<section class="box">
  <h3>Already fixed</h3>
  <ul class="plain">{rows}</ul>
  <p class="small">Changed your mind? Press <b>Undo the fixes</b> and paste the message into your AI chat.</p>
</section>"""


def extras(report: dict) -> str:
    lines = []
    unsupported = report.get("blind_spots", {}).get("unsupported_languages", {})
    skipped = sum(unsupported.values()) if isinstance(unsupported, dict) else 0
    if skipped:
        lines.append(f"◌ I couldn't check {skipped} {'file' if skipped == 1 else 'files'} "
                     f"because I can't read that kind of code yet.")
    worth = report.get("worth_a_look", 0)
    if worth:
        lines.append(f"◌ {worth} more {'place' if worth == 1 else 'places'} might be fine or might not. "
                     f"Only a person can tell. Ask your AI to \"show the ones worth a look\" to see them.")
    if not lines:
        return ""
    return '<section class="box quiet">' + "".join(f"<p>{text(line)}</p>" for line in lines) + "</section>"


def buttons(still_open: list, fixed: list, place: str) -> str:
    """The buttons. Each one copies a short message to paste into the AI chat.

    They appear twice: under the summary (for people who just want to fix
    everything) and after the cards (for people who read them first).
    """
    choices = []
    if still_open:
        choices += ['<button type="button" data-action="all" class="go">Fix all</button>',
                    '<button type="button" data-action="ticked">Fix the ones I ticked</button>',
                    '<button type="button" data-action="leave" class="quiet-button">Leave it</button>']
    if fixed:
        choices.append('<button type="button" data-action="undo" class="undo">↩ Undo the fixes</button>')
    row = f"""
  <div class="buttons">{''.join(choices)}</div>
  <p class="copied" role="status" aria-live="polite"></p>
  <input class="copy-text" type="text" readonly hidden aria-label="Message to paste into your AI chat">"""

    if place == "top":
        return f'<section class="actions top-actions">{row}\n</section>'

    note = ("Every fix can be undone." if fixed else "Nothing has been changed yet. Every fix can be undone.")
    return f"""
<section class="box next actions">
  <h3>What would you like to do?</h3>
  <p>Click a button. It copies a short message. Then paste it into your AI chat and press Enter.</p>{row}
  <noscript><p>Or type one of these in your AI chat: <b>"Fix all"</b>, <b>"Fix 1 and 3"</b> (the numbers on the boxes), <b>"Leave it"</b> or <b>"Undo the fixes"</b>.</p></noscript>
  <p class="small">{note}</p>
</section>"""


def footer(report: dict) -> str:
    notice = report.get("notice") or ""
    return f"""
<footer>
  <p>🔒 This page is only on your computer. Your code never leaves your computer.</p>
  <p>{text(notice)}</p>
  <p class="dim">DecalogueX {text(report.get("version", ""))}</p>
</footer>"""


# ---------------------------------------------------------------------------
# The fixed parts: the logo and the styling
# ---------------------------------------------------------------------------

# The DecalogueX ice star logo, drawn as a shape (no image file needed).
STAR = """<svg class="star" viewBox="0 0 200 200" aria-hidden="true">
<defs><linearGradient id="ice" x1="1" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#E6F7FF"/><stop offset="1" stop-color="#4FC3EE"/></linearGradient></defs>
<polygon fill="url(#ice)" points="100.0,0.0 114.2,56.3 158.8,19.1 137.2,73.0 195.1,69.1 146.0,100.0 195.1,130.9 137.2,127.0 158.8,180.9 114.2,143.7 100.0,200.0 85.8,143.7 41.2,180.9 62.8,127.0 4.9,130.9 54.0,100.0 4.9,69.1 62.8,73.0 41.2,19.1 85.8,56.3"/>
</svg>"""

# The page's only script: tick boxes and copy buttons. It uses textContent and
# fixed words only, and never reads text from the project.
SCRIPT = """
(function () {
  var MESSAGES = {
    all: "Fix all the DecalogueX problems",
    leave: "Leave the DecalogueX problems, don't change anything",
    undo: "Undo the DecalogueX fixes"
  };
  function ticked() {
    var numbers = [];
    document.querySelectorAll(".pick-box:checked").forEach(function (b) { numbers.push(String(parseInt(b.value, 10))); });
    return numbers;
  }
  function list(n) { return n.length === 1 ? n[0] : n.slice(0, -1).join(", ") + " and " + n[n.length - 1]; }
  function copy(place, words) {
    var status = place.querySelector(".copied");
    var box = place.querySelector(".copy-text");
    function done(ok) {
      status.textContent = ok
        ? "\u2714 Copied! Now paste it into your AI chat (Ctrl + V, or \u2318 + V on a Mac) and press Enter."
        : "Copy the words in the box below, then paste them into your AI chat and press Enter.";
    }
    box.value = words;
    box.hidden = false;
    function fallback() { box.select(); var ok = false; try { ok = document.execCommand("copy"); } catch (e) {} done(ok); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(words).then(function () { done(true); }, fallback);
    } else { fallback(); }
  }
  document.querySelectorAll(".pick-box").forEach(function (b) {
    b.addEventListener("change", function () {
      var n = ticked().length;
      document.querySelectorAll('[data-action="ticked"]').forEach(function (button) {
        button.textContent = n ? "Fix the " + n + " I ticked" : "Fix the ones I ticked";
      });
      b.closest(".card").classList.toggle("picked", b.checked);
    });
  });
  document.querySelectorAll("[data-action]").forEach(function (button) {
    button.addEventListener("click", function () {
      var place = button.closest(".actions");
      var action = button.getAttribute("data-action");
      if (action === "ticked") {
        var n = ticked();
        if (!n.length) {
          place.querySelector(".copied").textContent = "First tick the boxes on the problems you want fixed.";
          place.querySelector(".copy-text").hidden = true;
          return;
        }
        copy(place, "Fix DecalogueX problem" + (n.length > 1 ? "s " : " ") + list(n));
      } else if (MESSAGES[action]) {
        copy(place, MESSAGES[action]);
      }
    });
  });
})();
"""

# The browser only runs a script whose fingerprint matches this one exactly.
SCRIPT_FINGERPRINT = base64.b64encode(hashlib.sha256(SCRIPT.encode("utf-8")).digest()).decode("ascii")

# Blocks every kind of outside content and every script except the one above.
SAFETY_RULES = (f"default-src 'none'; script-src 'sha256-{SCRIPT_FINGERPRINT}'; style-src 'unsafe-inline'; "
                "img-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'")

HEAD = f"""<!doctype html>
<html lang="en-AU">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{SAFETY_RULES}">
<meta name="referrer" content="no-referrer">
<title>DecalogueX results</title>
<style>
:root {{
  --bg: #0f1420; --panel: #171e2d; --text: #e9eef7; --dim: #8b96ab;
  --ice: #9fd8ff; --red: #ff7a6b; --amber: #ffc861; --mint: #6fe3b4; --line: #263048;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text);
  font: 18px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
main {{ max-width: 760px; margin: 0 auto; padding: 32px 16px 64px; }}
p {{ margin: 0 0 10px; }}
.top {{ display: flex; align-items: center; gap: 16px; margin-bottom: 24px; }}
.star {{ width: 64px; height: 64px; flex: none;
  animation: spin 1.2s ease-out both; filter: drop-shadow(0 0 12px rgba(159,216,255,.5)); }}
.brand {{ font-weight: 800; letter-spacing: .12em; font-size: 20px; margin: 0; }}
.brand span {{ color: var(--ice); font-weight: 600; }}
.tag {{ color: var(--dim); margin: 0; font-size: 16px; }}
.loading .step {{ opacity: 0; animation: rise .5s ease-out forwards; color: var(--mint); }}
.loading .s1 {{ animation-delay: .3s; }}
.loading .s2 {{ animation-delay: .7s; }}
.dots {{ display: inline-flex; gap: 6px; margin-left: 8px; vertical-align: middle; }}
.dot {{ width: 10px; height: 10px; border-radius: 50%; background: var(--line); animation: light .3s forwards; }}
.summary {{ margin: 24px 0; opacity: 0; animation: rise .5s ease-out .9s forwards; }}
.big {{ font-size: 28px; font-weight: 800; margin-bottom: 8px; }}
.summary .big {{ color: var(--red); }}
.summary.good .big {{ color: var(--mint); }}
.pills {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.pill {{ padding: 4px 12px; border-radius: 999px; font-weight: 700; font-size: 16px; background: var(--panel); }}
.pill.red {{ color: var(--red); }} .pill.amber {{ color: var(--amber); }} .pill.mint {{ color: var(--mint); }}
.card {{ background: var(--panel); border-left: 6px solid var(--amber); border-radius: 14px;
  padding: 20px 22px; margin: 18px 0; opacity: 0; animation: slide .55s ease-out forwards; }}
.card.is-serious {{ border-left-color: var(--red); }}
.label {{ font-size: 14px; font-weight: 800; letter-spacing: .08em; color: var(--amber); }}
.card.is-serious .label {{ color: var(--red); }}
h2 {{ font-size: 23px; line-height: 1.3; margin: 4px 0 10px; }}
.icon {{ margin-right: 6px; }}
.why {{ font-size: 19px; }}
.action {{ font-size: 19px; margin-top: 12px; }}
.mint {{ color: var(--mint); }} .amber {{ color: var(--amber); }}
details {{ margin-top: 14px; color: var(--dim); font-size: 15px; }}
summary {{ cursor: pointer; }}
.code {{ font-family: ui-monospace, Consolas, monospace; font-size: 14px; overflow-wrap: anywhere; margin-top: 8px; }}
.box {{ background: var(--panel); border-radius: 14px; padding: 20px 22px; margin: 24px 0;
  opacity: 0; animation: rise .5s ease-out 1.2s forwards; }}
.box h3 {{ margin: 0 0 10px; font-size: 22px; }}
.quiet p {{ color: var(--dim); }}
.next {{ border: 2px solid var(--ice); }}
.top-actions {{ margin: 8px 0 20px; opacity: 0; animation: rise .5s ease-out 1s forwards; }}
.done {{ color: var(--mint); font-weight: 700; font-size: 19px; }}
button.undo {{ border-color: var(--amber); color: var(--amber); }}
.buttons {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 14px 0; }}
button {{ font: inherit; font-weight: 700; font-size: 18px; padding: 12px 20px; border-radius: 12px;
  border: 2px solid var(--ice); background: transparent; color: var(--text); cursor: pointer; }}
button:hover, button:focus-visible {{ background: var(--line); outline: none; }}
button.go {{ background: var(--mint); border-color: var(--mint); color: #0f1420; }}
button.quiet-button {{ border-color: var(--line); color: var(--dim); }}
.copied {{ color: var(--mint); font-weight: 700; min-height: 1.6em; }}
.copy-text {{ width: 100%; font: inherit; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--line);
  background: var(--bg); color: var(--text); }}
.pick {{ display: inline-flex; align-items: center; gap: 10px; margin-top: 12px; font-size: 17px; font-weight: 600;
  cursor: pointer; padding: 6px 12px; border-radius: 10px; background: var(--bg); }}
.pick input {{ width: 22px; height: 22px; accent-color: var(--mint); cursor: pointer; }}
.card.picked {{ outline: 2px solid var(--mint); }}
.choices {{ padding-left: 20px; }} .choices li {{ margin: 8px 0; }}
.plain {{ list-style: none; padding: 0; }}
.small {{ font-size: 15px; color: var(--dim); }}
.dim {{ color: var(--dim); }}
footer {{ margin-top: 40px; font-size: 15px; color: var(--dim); text-align: center; }}
@keyframes slide {{ from {{ opacity: 0; transform: translateX(-24px); }} to {{ opacity: 1; transform: none; }} }}
@keyframes rise {{ from {{ opacity: 0; transform: translateY(10px); }} to {{ opacity: 1; transform: none; }} }}
@keyframes spin {{ from {{ opacity: 0; transform: rotate(-90deg) scale(.6); }} to {{ opacity: 1; transform: none; }} }}
@keyframes light {{ to {{ background: var(--mint); }} }}
@media (prefers-reduced-motion: reduce) {{
  *, *::before, *::after {{ animation: none !important; opacity: 1 !important; }}
  .dot {{ background: var(--mint); }}
}}
@media print {{ * {{ animation: none !important; opacity: 1 !important; }} }}
</style>
</head>
<body>"""

#!/usr/bin/env python3
"""Log colouring in the Launcher output / Monitor alerts panes: a blocked launch is orange, a leak or alert red."""
import os, sys, tempfile
from pathlib import Path
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication, QPlainTextEdit
except ImportError:
    print("PySide6 not installed, skipping"); sys.exit(0)
tmp = Path(tempfile.mkdtemp()); os.environ["XDG_CONFIG_HOME"] = str(tmp); os.environ["XDG_CACHE_HOME"] = str(tmp)
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import wq_ui as ui  # noqa: E402

fails = 0
def check(ok, msg):
    global fails
    print(("ok   - " if ok else "FAIL - ") + msg); fails += 0 if ok else 1

def styles(line, prefix=True):
    return {st for _s, _l, st in ui.log_spans(line, prefix)}

P = "[g] "
check("blocked_bold" in styles(P + "VERDICT: LAUNCH BLOCKED — a preflight check failed, the game never ran."), "LAUNCH BLOCKED verdict is orange")
check("bad" in styles(P + "VERDICT: SANDBOX LEAK — the jail exposed 1 thing(s)"), "SANDBOX LEAK verdict is red")
check("bad" in styles(P + "VERDICT: REVIEW NEEDED — 2 alert(s) flagged."), "REVIEW NEEDED is still red")
check("warn_bold" in styles(P + "VERDICT: OK, minor notes — no alerts"), "OK, minor notes is amber")
check("warn_bold" in styles(P + "VERDICT: TAINTED — nothing new this run"), "TAINTED is amber")
check("verdict_ok" in styles(P + "VERDICT: CLEAN — no suspicious activity detected."), "CLEAN is still green")
check("blocked_bold" in styles(P + "--- Why it was blocked ---") and "heading" not in styles(P + "--- Why it was blocked ---"), "the 'Why it was blocked' heading is orange")
check("blocked_line" in styles(P + "wq: refusing to launch: YARA scan is switched on but cannot run"), "'wq: refusing to launch' line is orange")
check("blocked_line" in styles(P + "  [SANDBOX-VERIFY] FAIL: --nogroups is requested but not in effect"), "sandbox-verify failure line is orange")
check("blocked_line" not in styles(P + "[2026-11-28 14:03:10] [ALERT] Launch refused by the pre-launch scan"), "an ALERT line stays red")
check("blocked_line" not in styles(P + "wq: game exited with code 0"), "ordinary lines are not orange")

app = QApplication([])
settings = ui.Settings(); theme = ui.ThemeManager(app, settings)
ed = QPlainTextEdit(); hl = ui.LogHighlighter(ed.document(), theme, prefix=True)
ed.setPlainText("[g] VERDICT: LAUNCH BLOCKED — x\n[g] wq: refusing to launch: y\n[g] plain line")
def fg(block_no, col):
    b = ed.document().findBlockByNumber(block_no)
    for r in b.layout().formats():
        if r.start <= col < r.start + r.length: return r.format.foreground().color()
    return None
c = fg(0, 20)
check(c is not None and 15 <= c.hue() <= 40 and c.saturation() > 100, f"rendered verdict colour is orange (hue {c.hue() if c else None})")
c2 = fg(1, 10)
check(c2 is not None and 15 <= c2.hue() <= 40, "rendered 'refusing to launch' line is orange")
sys.exit(1 if fails else 0)

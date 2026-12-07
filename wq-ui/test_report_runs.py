"""Offscreen test: the Report tab's run picker, the older-run pages, and the "View report" flow after a run ends
(skipped without PySide6).  QT_QPA_PLATFORM=offscreen python3 wq-ui/test_report_runs.py"""
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox --disable-gpu")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    from PySide6.QtWidgets import QApplication
except ImportError:
    print("PySide6 not installed, skipping"); sys.exit(0)

T = Path(tempfile.mkdtemp())
os.environ["XDG_CONFIG_HOME"] = str(T / "cfg")
os.environ["XDG_CACHE_HOME"] = str(T / "cache")
q = T / "q"
q.mkdir()
for f in ("config.sh", "_launch-core.sh"):
    (q / f).write_text("# stub\n")
for f in ("wq-graph.py", "wq-graph.template.html"):
    (q / f).symlink_to(HERE.parent / f)
g1 = q / "g1"
(g1 / "game").mkdir(parents=True)
(g1 / "logs").mkdir()
(g1 / "game.conf").write_text("EXE=a.exe\n")
LOGS = {
    "alerts-20261201-100000.log": "[2026-12-01 10:00:00] [INFO] Game process started pid=10 ppid=1 cmd=/mnt/g/a.exe\n"
                                  "[2026-12-01 10:00:09] [INFO] Game process ended\n",
    "alerts-20261203-100000.log": "[2026-12-03 10:00:00] [INFO] Game process started pid=10 ppid=1 cmd=/mnt/g/a.exe\n"
                                  "[2026-12-03 10:00:05] [ALERT] Bait file opened: prefix/x/.ssh/id_ed25519 (SSH private key)\n"
                                  "[2026-12-03 10:00:06] [WARN] Bait folder listed: prefix/x/Desktop (notes)\n"
                                  "[2026-12-03 10:00:09] [INFO] Game process ended\n",
    "alerts-20261205-100000.log": "[2026-12-05 10:00:00] [INFO] Game process started pid=10 ppid=1 cmd=/mnt/g/a.exe\n"
                                  "[2026-12-05 10:00:09] [INFO] Game process ended\n",
    "alerts-20261205-120000-scan.log": "[2026-12-05 12:00:00] [INFO] scan only\n",      # not a run
}
for name, text in LOGS.items():
    (g1 / "logs" / name).write_text(text)

import wq_core as core  # noqa: E402
import wq_ui as ui  # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   - " if cond else "FAIL - ") + msg)
    fails += not cond


# ---- core helpers (no Qt needed)
runs = core.run_logs(g1)
check([p.name for p in runs] == ["alerts-20261205-100000.log", "alerts-20261203-100000.log", "alerts-20261201-100000.log"],
      "run_logs: newest first, scan-only logs left out")
check(core.run_label(runs[0]) == "2026-12-05 10:00  ·  clean", f"run_label clean: {core.run_label(runs[0])!r}")
check(core.run_label(runs[1]) == "2026-12-03 10:00  ·  1 alert, 1 warning", f"run_label alert: {core.run_label(runs[1])!r}")
only_scan = T / "q2" / "logs"
only_scan.mkdir(parents=True)
(only_scan / "alerts-20261205-120000-scan.log").write_text("x\n")
check(len(core.run_logs(T / "q2")) == 1, "run_logs: a game with only a scan log still lists it")
check(core.run_logs(T / "nope") == [], "run_logs: no such game")

# ---- the window
app = QApplication([])
settings = ui.Settings()
theme = ui.ThemeManager(app, settings)
theme.apply()
win = ui.MainWindow(settings, theme, q)
win.show()
win.tabs.currentChanged.connect(win.tabChanged)      # main() does this once the window exists
for i in range(win.tree.topLevelItemCount()):
    win.tree.topLevelItem(i).setSelected(True)
app.processEvents()
rt = win.report_tab
check(not rt.runs.isVisible(), "picker hidden before a report is shown")
check(not rt.btn_save.isEnabled(), "Save copy is disabled with nothing shown")

win.open_run_web(auto=True)
app.processEvents()
check(rt.runs.count() == 4 and rt.runs.itemText(0) == "Latest run", f"picker: Latest + 3 runs ({rt.runs.count()})")
check(rt.runs.isVisibleTo(rt) , "picker shown")
check(rt.path is not None and rt.path.name == "graph-latest.html", "latest run shows graph-latest.html")
check(rt.btn_save.isEnabled(), "Save copy enabled with a report open")

# pick the run with the decoy alert
i = rt.runs.findData("alerts-20261203-100000.log")
rt.runs.setCurrentIndex(i)
app.processEvents()
old = g1 / "logs" / "graph-20261203-100000.html"
check(old.is_file() and rt.path == old, "an older run builds and shows its own page")
check("Decoy files touched" in old.read_text(), "the older page holds that run's findings")
check('"stamp":"20261205-100000"' in (g1 / "logs" / "graph-latest.html").read_text(), "graph-latest.html still holds the newest run")

# selecting "Latest run" again goes back
rt.runs.setCurrentIndex(0)
app.processEvents()
check(rt.path.name == "graph-latest.html", "Latest run goes back to graph-latest.html")

# a new run appears: the picker grows and keeps its place on Latest
(g1 / "logs" / "alerts-20261206-100000.log").write_text(
    "[2026-12-06 10:00:00] [INFO] Game process started pid=10 ppid=1 cmd=/mnt/g/a.exe\n"
    "[2026-12-06 10:00:04] [ALERT] Bait file opened: prefix/x/Login Data (browser logins)\n"
    "[2026-12-06 10:00:09] [INFO] Game process ended\n")
win.on_finished("g1", 0)
app.processEvents()
check(win.btn_view_report.isVisibleTo(win.statusBar()) or not win.isVisible(), "View report button appears after an alert run")
check(win._report_for == "g1", "button remembers the game")
check("●" in win.tabs.tabText(win.tabs.indexOf(rt)), "Report tab gets a dot")
win.tabs.setCurrentWidget(rt)
app.processEvents()
check(rt.runs.count() == 5, f"picker lists the new run ({rt.runs.count()})")
check(win.tabs.tabText(win.tabs.indexOf(rt)) == "Report", "dot clears when the tab is opened")
check(not win.btn_view_report.isVisible(), "button hides when the report is opened")

# "open the report after an alert" setting
settings.data["report_on_alert"] = True
win.tabs.setCurrentIndex(0)
(g1 / "logs" / "alerts-20261207-100000.log").write_text(
    "[2026-12-07 10:00:00] [INFO] Game process started pid=10 ppid=1 cmd=/mnt/g/a.exe\n"
    "[2026-12-07 10:00:04] [ALERT] Bait file opened: prefix/x/Login Data (browser logins)\n"
    "[2026-12-07 10:00:09] [INFO] Game process ended\n")
win.on_finished("g1", 0)
app.processEvents()
check(win.tabs.currentWidget() is rt, "report_on_alert opens the Report tab after an alert run")

win._save_session = lambda: None
print("FAILED" if fails else "ALL REPORT-RUN TESTS PASSED")
os._exit(1 if fails else 0)

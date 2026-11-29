#!/usr/bin/env python3
"""TAINTED in wq-ui: the Last run column, the run history, notifications, the Runs tab banner and Clear taint."""
import os, sys, tempfile, time
from pathlib import Path
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
tmp = Path(tempfile.mkdtemp()); os.environ["XDG_CONFIG_HOME"] = str(tmp); os.environ["XDG_CACHE_HOME"] = str(tmp)
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import wq_core as core, wq_notify, wq_runlog  # noqa: E402

fails = 0
def check(ok, msg):
    global fails
    print(("ok   - " if ok else "FAIL - ") + msg); fails += 0 if ok else 1

g = tmp / "g1"; (g / "logs").mkdir(parents=True)
def run(stamp, alert_lines):
    (g / "logs" / f"alerts-{stamp}.log").write_text("\n".join(alert_lines) + "\n")
    (g / "logs" / f"launch-{stamp}.log").write_text("started\n")
CLEAN = ["[2026-11-28 10:00:00] [INFO] Game process ended."]
run("20261128-100000", CLEAN)
check(core.last_run(g)[0] == "clean", "no marker: a clean run is clean")
(g / "logs" / ".tainted").write_text(f"{time.mktime(time.strptime('2026-11-27 09:00', '%Y-%m-%d %H:%M'))}\n2026-11-27 09:00\nExecutable written to startup folder\n")
check(core.last_run(g)[0:2] == ("tainted", "⚠ tainted"), "marker: the same clean run is tainted (cache sees the marker)")
t = core.taint_info(g)
check(t is not None and t[1] == "2026-11-27 09:00" and "startup" in t[2], "taint_info returns the date and the reason")
run("20261128-110000", ["[2026-11-28 11:00:00] [WARN] mild"]); time.sleep(0.01)
check(core.last_run(g)[0] == "notes", "notes stay notes")
run("20261128-120000", ["[2026-11-28 12:00:00] [ALERT] bad thing"])
check(core.last_run(g)[0] == "alert", "alerts stay alerts")
run("20261128-130000", CLEAN)
check(core.last_run(g)[0] == "tainted", "clean again after an alert: tainted")

hist = wq_runlog.run_history(g, 20)
check([s.status for s in hist][-1] == "tainted", f"run history marks the newest clean run tainted ({[s.status for s in hist]})")
check(wq_runlog.trend_note(hist) == "", "a tainted run is not reported as a new finding by the trend note")
m = wq_notify.finish_message("g1", "tainted", "⚠ tainted", 0)
check(m is not None and "tainted" in m[0], "a tainted run ends with a notification")

# Qt: Runs tab banner + Clear taint
try:
    from PySide6.QtWidgets import QApplication, QMessageBox
except ImportError:
    print("PySide6 not installed, Runs tab part skipped"); sys.exit(1 if fails else 0)
import wq_ui as ui, wq_visuals  # noqa: E402
app = QApplication([])
settings = ui.Settings(); theme = ui.ThemeManager(app, settings)
tab = wq_visuals.RunsTab(theme)
class G:  # minimal game
    name = "g1"; path = g
tab.set_game(G); tab.show(); tab.refresh()
check(tab.taint_row.isVisible() and "TAINTED" in tab.taint_label.text(), "Runs tab shows the taint banner")
check(any("tainted" in tab.combo.itemText(i) for i in range(tab.combo.count())), "the run list says tainted")
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.No)
tab._clear_taint()
check(core.taint_info(g) is not None, "answering No keeps the taint")
QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
got = []; tab.taint_cleared.connect(lambda: got.append(1))
tab._clear_taint()
check(core.taint_info(g) is None and not tab.taint_row.isVisible() and got == [1], "Clear taint removes the marker, hides the banner and signals")
check(core.last_run(g)[0] == "clean", "after clearing the last run is clean again")
sys.exit(1 if fails else 0)

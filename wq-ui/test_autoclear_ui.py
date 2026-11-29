#!/usr/bin/env python3
"""The Monitor tab's "Auto-clear" tickbox: a new run empties the launcher output, unless it is off or another game is running."""
import os, sys, tempfile
from pathlib import Path
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication
except ImportError:
    print("PySide6 not installed, skipping"); sys.exit(0)
tmp = Path(tempfile.mkdtemp()); os.environ["XDG_CONFIG_HOME"] = str(tmp); os.environ["XDG_CACHE_HOME"] = str(tmp)
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import wq_ui as ui  # noqa: E402

fails = 0
def check(ok, msg):
    global fails
    print(("ok   - " if ok else "FAIL - ") + msg); fails += 0 if ok else 1

app = QApplication([])
settings = ui.Settings(); settings.data["qroot"] = str(HERE.parent)
win = ui.MainWindow(settings, ui.ThemeManager(app, settings), HERE.parent)
class G:
    name = "g"; exe_ready = True; path = tmp / "g"
G.path.mkdir(); (G.path / "launch-quarantine.sh").write_text("#!/bin/sh\n")
win.xray_tab.chk_auto.setChecked(False); win._start_game = lambda *a: None

check(win.chk_autoclear.isChecked(), "Auto-clear is on by default")
win.console.appendPlainText("old run"); win.launch(G)
check(win.console.toPlainText() == "", "a new run empties the launcher output")
win.chk_autoclear.setChecked(False)
check(settings.data["console_autoclear"] is False and "console_autoclear" in (tmp / "wq-ui" / "settings.json").read_text(), "the choice is saved")
win.console.appendPlainText("keep me"); win.launch(G)
check(win.console.toPlainText() == "keep me", "off: earlier output stays")
win.chk_autoclear.setChecked(True); win.procs["other"] = {}
win.launch(G)
check(win.console.toPlainText() == "keep me", "on, but another game is running: its output is not wiped")
sys.exit(1 if fails else 0)

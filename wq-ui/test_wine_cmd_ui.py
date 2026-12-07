#!/usr/bin/env python3
"""The Protection tab's "CMD" button (Wine games only): enabled for one Wine game, refuses without a prefix,
and starts the launcher in a terminal with WQ_RUN_EXE=@prefix/.../cmd.exe and WQ_WINE_CMD=1."""
import os, sys, tempfile
from pathlib import Path
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication, QMessageBox
except ImportError:
    print("PySide6 not installed, skipping"); sys.exit(0)
tmp = Path(tempfile.mkdtemp()); os.environ["XDG_CONFIG_HOME"] = str(tmp); os.environ["XDG_CACHE_HOME"] = str(tmp)
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import wq_ui as ui  # noqa: E402
import wq_core as core  # noqa: E402

fails = 0
def check(ok, msg):
    global fails
    print(("ok   - " if ok else "FAIL - ") + msg); fails += 0 if ok else 1

app = QApplication([])
settings = ui.Settings(); settings.data["qroot"] = str(HERE.parent)
win = ui.MainWindow(settings, ui.ThemeManager(app, settings), HERE.parent)
win.xray_tab.chk_auto.setChecked(False)
shown = []
QMessageBox.warning = staticmethod(lambda *a, **k: shown.append(a[1]))
QMessageBox.information = staticmethod(lambda *a, **k: shown.append(a[1]))

import shutil
if not shutil.which("firejail"):
    (tmp / "bin").mkdir(); fj = tmp / "bin" / "firejail"; fj.write_text("#!/bin/sh\n"); fj.chmod(0o755)
    os.environ["PATH"] = f"{tmp / 'bin'}:{os.environ['PATH']}"

gd = tmp / "Wg"; (gd / "game").mkdir(parents=True)
(gd / "launch-quarantine.sh").write_text("#!/bin/sh\n")
g = core.Game("Wg", gd, {"EXE": ["a.exe"]}, True)
n = tmp / "Ng"; (n / "game").mkdir(parents=True)
ng = core.Game("Ng", n, {"EXE": ["a.sh"], "RUNNER": ["native"]}, True)

check(not win.cmd_btn.isEnabled() and not win.act_cmd.isEnabled(), "disabled with nothing selected")
win.single = lambda: g; win.resolve_pending = lambda *_: True
win.open_wine_cmd()
check(shown and "no prefix" in shown[-1].lower(), "no prefix yet: asks for a launch first")

pf = gd / "prefix"; (pf / "drive_c/windows/system32").mkdir(parents=True)
(pf / "system.reg").write_text(""); (pf / "drive_c/windows/system32/cmd.exe").write_bytes(b"MZ")
spawned = []
win._spawn_terminal = lambda *a, **k: spawned.append((a, k))
win.open_wine_cmd()
check(len(spawned) == 1, "with a prefix: one terminal is started")
a, k = spawned[0]
check(k["env_extra"]["WQ_RUN_EXE"] == "@prefix/drive_c/windows/system32/cmd.exe" and k["env_extra"]["WQ_WINE_CMD"] == "1",
      "env asks the launcher for cmd.exe in CMD mode")
check(k["env_extra"].get("WQ_XRAY_BASELINE", "0") == "0", "baseline off when 'snapshot before launch' is off")
check("Wg" in win._cmd_open, "the game counts as busy while CMD is open")
win.open_wine_cmd()
check(len(spawned) == 1, "a second CMD for the same game is refused")
launched = []; win._start_game = lambda *x: launched.append(x)
win.launch(g)
check(not launched, "a normal launch is refused while CMD is open")
win._wine_cmd_closed("Wg")
check("Wg" not in win._cmd_open, "closing the terminal frees the game")

# Proton's prefix has cmd.exe as a symlink into the Proton build: accepted only when it ends in <qroot>/_proton
win.single = lambda: g
c = pf / "drive_c/windows/system32/cmd.exe"; c.unlink()
(HERE.parent / "_proton" / "T" / "files").mkdir(parents=True, exist_ok=True)
real = HERE.parent / "_proton" / "T" / "files" / "cmd.exe"; real.write_bytes(b"MZ"); c.symlink_to(real)
win._cmd_open.discard("Wg"); n0 = len(spawned)
win.open_wine_cmd()
check(len(spawned) == n0 + 1, "cmd.exe symlinked into _proton is accepted")
win._wine_cmd_closed("Wg")
evil = tmp / "cmd.exe"; evil.write_bytes(b"MZ"); c.unlink(); c.symlink_to(evil); n0 = len(spawned)
win.open_wine_cmd()
check(len(spawned) == n0 and "symlink" in shown[-1] or shown[-1] == "cmd.exe not usable", "a symlink anywhere else is refused")
import shutil as _sh; _sh.rmtree(HERE.parent / "_proton" / "T")
if not any((HERE.parent / "_proton").iterdir()): (HERE.parent / "_proton").rmdir()

win.single = lambda: ng; n_before = len(spawned)
win.open_wine_cmd()
check(len(spawned) == n_before, "a native game gets no CMD (that is what Shell is for)")
sys.exit(1 if fails else 0)

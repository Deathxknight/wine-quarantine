"""Offscreen test: Trusted preset differs for Windows and Linux games, and the Add to Lutris dialog/button
   (skipped without PySide6).  QT_QPA_PLATFORM=offscreen python3 wq-ui/test_trusted_lutris_ui.py"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    from PySide6.QtWidgets import QApplication
except ImportError:
    print("PySide6 not installed, skipping"); sys.exit(0)

T = Path(tempfile.mkdtemp())
os.environ["XDG_CONFIG_HOME"] = str(T / "cfg")
os.environ["XDG_CACHE_HOME"] = str(T / "cache")
os.environ["WQ_LUTRIS_SEARCH"] = "0"          # never touch the network from a test
os.environ["WQ_LUTRIS_DATA"] = str(T / "lutris-data")
os.environ["WQ_LUTRIS_CONFIG"] = str(T / "lutris-conf")
q = T / "q"
q.mkdir()
for f in ("config.sh", "_launch-core.sh"):
    (q / f).write_text("# stub\n")
(q / "g1" / "game").mkdir(parents=True)
(q / "g1" / "game.conf").write_text("EXE=a.exe\nFJ_NOSOUND=0\n")
(q / "g2" / "game").mkdir(parents=True)
(q / "g2" / "game.conf").write_text("EXE=b.sh\nRUNNER=native\n")
(q / "g2" / "launch-quarantine.sh").write_text("#!/bin/sh\n")

import wq_core as core  # noqa: E402
import wq_ui as ui  # noqa: E402

app = QApplication([])
settings = ui.Settings()
theme = ui.ThemeManager(app, settings)
theme.apply()
win = ui.MainWindow(settings, theme, q)
win.show()
fails = 0


def check(cond, msg):
    global fails
    print(("ok   - " if cond else "FAIL - ") + msg)
    fails += not cond


def select(*names):
    win.tree.clearSelection()
    for i in range(win.tree.topLevelItemCount()):
        it = win.tree.topLevelItem(i)
        if it.text(0) in names:
            it.setSelected(True)
    app.processEvents()


def active():
    return win.preset_group.checkedButton().text()

def drop_edits():
    """Applying a preset only stages boxes; drop them so selecting another game does not ask what to do with them."""
    win.dirty.clear()
    win.staged.clear()
    win.update_apply_bar()


def on(key):
    from PySide6.QtCore import Qt
    return win.boxes[key].checkState() == Qt.CheckState.Checked


select("g1")
win._apply_preset("Trusted")
check(active() == "Trusted", "Windows game: Trusted shows as the active preset")
check(not on("FJ_XEPHYR") and not on("FJ_NO_GPU") and not on("FJ_GAME_RO"),
      "Windows game: no Xephyr, GPU on, game folder writable (Balanced)")
check(on("FJ_NODBUS") and on("MONITOR_KILL"), "Windows game: the floor and the monitor kill switch are still on")
check(not on("PRESCAN") and not on("CLAM_SCAN") and not on("YARA_SCAN") and not on("CAPA_SCAN"), "Windows game: pre-launch check, ClamAV, YARA and capa are all off")

drop_edits()
select("g2")
win._apply_preset("Trusted")
check(active() == "Trusted", "Linux game: Trusted shows as the active preset")
check(not on("FJ_XEPHYR") and not on("FJ_NO_GPU") and not on("FJ_GAME_RO"),
      "Linux game: no Xephyr, GPU on, game folder writable")
check(on("FJ_NOSOUND") and on("FJ_MEMFD") and on("FJ_MDWX") and on("FJ_RESTRICT_NS") and on("FJ_UMU_RO"),
      "Linux game: the rest stays Strict")
check(not on("PRESCAN") and not on("CLAM_SCAN") and not on("YARA_SCAN") and not on("CAPA_SCAN") and on("MONITOR_KILL"),
      "Linux game: no scanning, the monitor kill switch stays on")
win._apply_preset("Balanced")
check(active() == "Balanced", "Linux game: Balanced still works")
win._apply_preset("Strict")
check(active() == "Strict", "Linux game: Strict still works")

drop_edits()
select("g1", "g2")
win._apply_preset("Trusted")
check("one kind at a time" in win.statusBar().currentMessage(), "mixed selection: Trusted says to pick one kind")

# Add to Lutris: one game only
drop_edits()
select("g1", "g2")
check(not win.act_lutris.isEnabled(), "Add to Lutris is off with two games selected")
drop_edits()
select("g2")
check(win.act_lutris.isEnabled(), "Add to Lutris is on with one game selected")

import wq_dialogs  # noqa: E402
import wq_lutris  # noqa: E402
d = wq_dialogs.LutrisDialog(win, "Hollow Knight", str(q / "g2"), False, True)
check(d.name_edit.text() == "Hollow Knight" and d.stub_edit.text() == "hollow-knight", "dialog suggests the name and a stub")
check(d.ok_btn.isEnabled() and d.ok_btn.text() == "Add to Lutris" and not d.rm_btn.isVisibleTo(d), "dialog: add enabled, no Remove yet")
d.stub_edit.setText("Not A Slug!")
check(not d.ok_btn.isEnabled() and "stub" in d.status.text().lower(), "dialog: a bad stub disables Add and says why")
d.stub_edit.setText("hollow-knight-silksong")
check(d.ok_btn.isEnabled() and d.values() == ("Hollow Knight", "hollow-knight-silksong"), "dialog: values come back trimmed")
d2 = wq_dialogs.LutrisDialog(win, "x", str(q / "g2"), False, False)
check(not d2.ok_btn.isEnabled() and "Lutris library not found" in d2.status.text(), "dialog: no Lutris library -> Add disabled with a reason")
(T / "lutris-data").mkdir()
import sqlite3
c = sqlite3.connect(T / "lutris-data" / "pga.db")
c.execute("CREATE TABLE games (id INTEGER PRIMARY KEY, name TEXT, slug TEXT, installer_slug TEXT, platform TEXT, runner TEXT, executable TEXT, directory TEXT, updated DATETIME, installed INTEGER, installed_at INTEGER, configpath TEXT, hidden INTEGER)")
c.commit(); c.close()
wq_lutris.add(q / "g2", "Hollow Knight", "hollow-knight")
d3 = wq_dialogs.LutrisDialog(win, "g2", str(q / "g2"), wq_lutris.is_listed(q / "g2"), True)
check(d3.name_edit.text() == "Hollow Knight" and d3.stub_edit.text() == "hollow-knight" and d3.ok_btn.text() == "Update in Lutris"
      and d3.rm_btn.isVisibleTo(d3), "dialog: a registered game offers its saved name and stub, Update and Remove")

# the Stub list: filled from lutris.net results, filtered by the name, never overwrites what was typed
d4 = wq_dialogs.LutrisDialog(win, "Hollow Knight", str(q / "g2"), False, True)
d4.stub_edit.setText("my-own")
d4._on_results(wq_lutris.parse_search('{"results": [{"name": "Hollow Knight", "slug": "hollow-knight", "year": 2017, '
                                     '"platforms": [{"name": "Linux"}]}, {"name": "Hollow Knight: Silksong", "slug": "hollow-knight-silksong"}]}'))
check(d4.stub_combo.count() == 2 and "hollow-knight" in d4.stub_combo.itemText(0) and "2017" in d4.stub_combo.itemText(0),
      "stub list shows the matches with name, year and slug")
check(d4.stub_edit.text() == "my-own" and "2 matches" in d4.search_note.text(), "results do not overwrite a stub the person typed")
d4._picked(1)
check(d4.values()[1] == "hollow-knight-silksong" and d4.ok_btn.isEnabled(), "picking a match fills the stub")
d4._on_results([])
check(d4.stub_combo.count() == 0 and "No match" in d4.search_note.text() and d4.stub_edit.text() == "hollow-knight-silksong",
      "no matches: says so, keeps the stub")
d4._on_results(None, "gaierror: [Errno -2] Name or service not known")
check("Could not search lutris.net" in d4.search_note.text() and "Name or service not known" in d4.search_note.text()
      and d4.ok_btn.isEnabled(), "offline: says why, the stub can still be typed")
check(not d4._search_on, "WQ_LUTRIS_SEARCH=0 turns the search off")

# the real request path, against a local stand-in for lutris.net: debounce -> GET ?search=<name> -> list filled
import http.server, json as _json, threading, time as _time
from urllib.parse import urlparse, parse_qs
seen = []
class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        seen.append(qs.get("search", [""])[0])
        body = _json.dumps({"results": [{"name": "Terraria", "slug": "terraria", "year": 2011, "platforms": [{"name": "Linux"}]}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
wq_lutris.SEARCH_URL = f"http://127.0.0.1:{srv.server_port}/api/games"
os.environ["WQ_LUTRIS_SEARCH"] = "1"
d5 = wq_dialogs.LutrisDialog(win, "Terra", str(q / "g2"), False, True)
d5.name_edit.setText("Terraria")                    # typing again restarts the wait: one request for the final name
end = _time.time() + 8
while d5.stub_combo.count() == 0 and _time.time() < end:
    app.processEvents(); _time.sleep(0.02)
check(d5.stub_combo.count() == 1 and seen and seen[-1] == "Terraria", f"live path: the typed name is searched ({seen}) and the list fills")
check(len(seen) == 1, "live path: typing waits a moment, one request")
d5.close()
srv.shutdown()
os.environ["WQ_LUTRIS_SEARCH"] = "0"

print("\nTRUSTED/LUTRIS UI TESTS " + ("FAILED" if fails else "PASSED"))
sys.exit(1 if fails else 0)

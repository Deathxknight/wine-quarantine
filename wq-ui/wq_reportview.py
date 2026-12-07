"""Run report shown inside the wq-ui window (QtWebEngine), so no browser is needed.

The report is the self-contained page written by wq-graph.py. If QtWebEngine is not installed
(Arch: the pyside6 package pulls in qt6-webengine; pip: PySide6 includes it) AVAILABLE is False and
callers fall back to the system browser.
"""
from __future__ import annotations

from pathlib import Path

import wq_themes

import json
import re
import shutil
import sys
import time

from PySide6.QtCore import QTimer, QUrl, Qt, Signal
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QLabel, QPushButton, QSizePolicy,
                               QVBoxLayout, QWidget)

try:
    from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile, QWebEngineScript, QWebEngineSettings
    from PySide6.QtWebEngineWidgets import QWebEngineView
    AVAILABLE = True
except ImportError:                                # QtWebEngine missing: the caller opens the browser instead
    AVAILABLE = False


if AVAILABLE:
    class _Page(QWebEnginePage):
        """Keeps the report page itself in the view; web links (ATT&CK) go to the system browser."""

        def acceptNavigationRequest(self, url, nav_type, is_main_frame):
            if url.scheme() in ("http", "https"):
                QDesktopServices.openUrl(url)
                return False
            return super().acceptNavigationRequest(url, nav_type, is_main_frame)

        def javaScriptConsoleMessage(self, level, message, line, source):
            """A script error in the report would otherwise vanish into a blank page: say it on the terminal."""
            if level != QWebEnginePage.JavaScriptConsoleMessageLevel.InfoMessageLevel:
                print(f"wq report page: {message} ({Path(str(source)).name}:{line})", file=sys.stderr, flush=True)


def _mix(a: str, b: str, t: float) -> str:
    """a with t of b mixed in (both '#rrggbb'-style colours)."""
    ca, cb = QColor(a), QColor(b)
    return QColor(round(ca.red() + (cb.red() - ca.red()) * t), round(ca.green() + (cb.green() - ca.green()) * t),
                  round(ca.blue() + (cb.blue() - ca.blue()) * t)).name()


def _on(bg: str) -> str:
    """Readable text colour on a coloured badge."""
    return "#ffffff" if wq_themes.contrast("#ffffff", bg) >= wq_themes.contrast("#16181c", bg) else "#16181c"


# Bundled fonts the report page loads itself (as @font-face from the file): the page runs in a separate web
# process, which does not always see fonts that only the Qt app registered.
_BUNDLED = {"monocraft": [("Monocraft", "Monocraft.ttf", 400)],
            "pixelify sans": [("Pixelify Sans", "PixelifySans-Regular.ttf", 400), ("Pixelify Sans", "PixelifySans-Bold.ttf", 700)]}


def _qss_font(qss: str) -> tuple[list[str], str]:
    """Families and size of the theme's `* { font-family: ...; font-size: ...; }` rule (the font the whole app uses)."""
    m = re.search(r"(?m)^\*\s*\{([^}]*)\}", qss or "")
    if not m:
        return [], ""
    fam = re.search(r"font-family:\s*([^;]+);", m.group(1))
    size = re.search(r"font-size:\s*(\d+)px", m.group(1))
    names = [x.strip().strip("\"'") for x in fam.group(1).split(",")] if fam else []
    return names, (size.group(1) + "px" if size else "")


def _faces(names: list[str]) -> list[dict]:
    out = []
    for n in names:
        for fam, fn, weight in _BUNDLED.get(n.lower(), []):
            f = wq_themes.ASSETS_DIR / "fonts" / fn
            if f.is_file():
                out.append({"family": fam, "url": QUrl.fromLocalFile(str(f)).toString(), "weight": weight})
    return out


def theme_payload(tokens: dict, mode: str, theme=None, font: str = "") -> dict:
    """The app's colour tokens as the report page's CSS variables (the page only knows variable names)."""
    g = lambda k, d: tokens.get(k) if QColor(tokens.get(k, "")).isValid() else d    # noqa: E731
    dark = mode == "dark"
    bg, panel = g("surface", "#16181c"), g("surface_container", "#1e2227")
    panel2, ink = g("surface_container_high", "#2a2f36"), g("on_surface", "#e3e5e8")
    acc = g("primary", "#7fc4b8")
    ok, warn, bad = g("ok", "#7fd69a"), g("warn", "#e8b95a"), g("error", "#f2736b")
    v = {"--bg": bg, "--panel": panel, "--panel2": panel2, "--ink": ink, "--mute": g("on_surface_variant", "#9aa1ab"),
         "--line": g("outline", "#3a4048"), "--acc": acc, "--ok": ok, "--warn": warn, "--bad": bad,
         "--new": g("accent2", acc), "--hov": _mix(panel2, ink, .07), "--sel": _mix(panel, acc, .24 if dark else .18),
         "--code": _mix(bg, ink, .05), "--onok": _on(ok), "--onwarn": _on(warn), "--onbad": _on(bad), "--onacc": _on(g("accent2", acc))}
    qss = getattr(theme, "qss", "") or ""
    names, size = _qss_font(qss)                    # the font the app itself is using under this theme
    faces = _faces(names)
    if names:                                       # the generic family last, as in the stylesheet
        v["--font"] = ", ".join(f'"{n}"' if n.lower() not in ("monospace", "sans-serif", "serif") else n for n in names)
        if size and "border-radius: 2px" not in qss:
            v["--fs"] = size                        # pixel faces are drawn at a fixed size; the page's 13.5px looks off
    if "border-radius: 0" in qss and "border-image" in qss:     # Pixel and Minecraft: square corners everywhere
        v.update({"--r": "0", "--rl": "0", "--rp": "0"})
    if font:
        v["--font"] = f'"{font}",{v.get("--font", "system-ui,sans-serif")}'
    return {"mode": mode, "vars": v, "faces": faces}


class ReportTab(QWidget):
    EMPTY = "Pick a game on the left: its latest run report shows here."

    games_toggled = Signal(bool)                    # the "Hide games" box changed (True = hide the game list)
    run_chosen = Signal(str)                        # the run picker changed: an alerts-*.log name, "" = the latest run
    logs_requested = Signal()                       # the Logs button: open the game's logs folder

    WATCH_MS = 2000                                 # how often the shown file is checked for a newer version

    def __init__(self, parent=None):
        super().__init__(parent)
        self.path: Path | None = None
        self._mtime = 0
        self._crashes = 0                           # web-engine process crashes in a row (reset by a good load)
        self._last_reload = 0.0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        bar = QHBoxLayout()
        bar.setContentsMargins(0, 4, 0, 4)
        self.title = QLabel("")
        self.title.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)   # a long path never widens the window
        self.runs = QComboBox()
        self.runs.setToolTip("Which run to show. “Latest run” follows a run that is still going; pick an older one to look back.")
        self.runs.setMinimumContentsLength(22)
        self.runs.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.runs.setVisible(False)
        self.runs.currentIndexChanged.connect(self._run_picked)
        self.chk_hide = QCheckBox("Hide games")
        self.chk_hide.setToolTip("Hide the game list while this tab is open, so the report gets the whole window. "
                                 "Untick it to pick another game from here.")
        self.chk_hide.toggled.connect(self.games_toggled)
        self.btn_reload = QPushButton("Reload")
        self.btn_reload.clicked.connect(self.reload)
        self.btn_logs = QPushButton("Logs")
        self.btn_logs.setToolTip("Open this game's logs folder (the raw alert log, scan output and registry diffs).")
        self.btn_logs.clicked.connect(self.logs_requested)
        self.btn_save = QPushButton("Save copy…")
        self.btn_save.setToolTip("Save this report as one HTML file you can keep or send. It opens in any browser.")
        self.btn_save.clicked.connect(self.save_copy)
        self.btn_browser = QPushButton("Open in browser")
        self.btn_browser.clicked.connect(self.open_external)
        bar.addWidget(self.title, 1)
        bar.addWidget(self.runs)
        bar.addWidget(self.chk_hide)
        for b in (self.btn_reload, self.btn_logs, self.btn_save, self.btn_browser):
            bar.addWidget(b)
        lay.addLayout(bar)
        self.view = None
        if AVAILABLE:
            self.profile = QWebEngineProfile("wq-report", self)       # named = persistent, so the page's theme choice is kept
            self.profile.downloadRequested.connect(self._download)
            self.page = _Page(self.profile, self)
            st = self.page.settings()
            st.setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanAccessClipboard, True)
            st.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, False)
            self.page.newWindowRequested.connect(self._new_window)
            self.page.loadFinished.connect(self._loaded)
            self.page.renderProcessTerminated.connect(self._crashed)
            self._script = None
            self.page.setBackgroundColor(QColor("#16181c"))     # never the white flash; set_theme picks the real colour
            self.view = QWebEngineView(self)
            self.view.setPage(self.page)
            lay.addWidget(self.view, 1)
            self.show_message(self.EMPTY)          # after the view exists, or the first paint is an empty page
            self._watch = QTimer(self)
            self._watch.timeout.connect(self._check_file)
            self._watch.start(self.WATCH_MS)
        self._sync_buttons()

    # -- run picker ---------------------------------------------------------------------------------------------
    def set_runs(self, items: list[tuple[str, str]], current: str = "") -> None:
        """items: (label, alerts-log name), newest first. The first entry of the picker is always “Latest run”.
        Nothing is announced: this only refreshes the list (a finished run adds one, a new game replaces it all)."""
        self.runs.blockSignals(True)
        self.runs.clear()
        self.runs.addItem("Latest run", "")
        for label, name in items:
            self.runs.addItem(label, name)
        i = self.runs.findData(current) if current else 0
        self.runs.setCurrentIndex(max(i, 0))
        self.runs.blockSignals(False)
        self.runs.setVisible(bool(items))

    def chosen_run(self) -> str:
        return self.runs.currentData() or ""

    def _run_picked(self, _i: int) -> None:
        self.run_chosen.emit(self.chosen_run())

    def _sync_buttons(self) -> None:
        have = self.path is not None
        self.btn_save.setEnabled(have)
        self.btn_browser.setEnabled(have)
        self.btn_reload.setEnabled(have and self.view is not None)

    def save_copy(self) -> None:
        if self.path is None or not self.path.is_file():
            return
        game, run = self.path.parent.parent.name, self.path.stem.replace("graph-", "").replace("graph", "run-report")
        name, _ = QFileDialog.getSaveFileName(self, "Save report", str(Path.home() / f"{game}-{run}.html"), "HTML (*.html)")
        if name:
            try:
                shutil.copyfile(self.path, name)
            except OSError as e:
                self.title.setText(f"Could not save the report: {e}")

    def games_hidden(self) -> bool:
        return self.chk_hide.isChecked()

    def set_games_hidden(self, hidden: bool) -> None:
        """Set the box without announcing it (used when restoring the saved choice)."""
        self.chk_hide.blockSignals(True)
        self.chk_hide.setChecked(bool(hidden))
        self.chk_hide.blockSignals(False)

    def show_message(self, text: str) -> None:
        """A themed note in place of a report (nothing selected, no runs yet)."""
        self.path = None
        self.title.setText("")
        self._sync_buttons()
        if self.view is not None:
            esc = text.replace("&", "&amp;").replace("<", "&lt;")
            self.view.setHtml('<body style="margin:0;height:100vh;display:grid;place-items:center;background:var(--bg,#16181c);'
                              'color:var(--mute,#9aa1ab);font:15px var(--font,system-ui,sans-serif);text-align:center">'
                              f'<p style="max-width:34em;padding:2em">{esc}</p></body>')

    def show_file(self, path: Path) -> None:
        self.path = Path(path)
        self.title.setText(self.path.parent.parent.name)           # the page names the run; the tooltip has the path
        self.title.setToolTip(str(self.path))
        self._mtime = self._stamp()
        self._sync_buttons()
        if self.view is not None:
            self.view.setUrl(QUrl.fromLocalFile(str(self.path)))

    def reload(self) -> None:
        if self.view is not None and self.path is not None:
            self._mtime = self._stamp()
            self._last_reload = time.monotonic()
            self.view.reload()

    def showEvent(self, ev):  # noqa: N802  (Qt override)
        """A page set while this tab was hidden (app restored on the Report tab, a selection change on another tab)
        can end up blank: when the tab is shown and the view is not on the report, point it there again."""
        super().showEvent(ev)
        if self.view is not None and self.path is not None:
            want = QUrl.fromLocalFile(str(self.path))
            if self.view.url() != want:
                self.view.setUrl(want)

    def _loaded(self, ok: bool) -> None:
        if ok:
            self._crashes = 0
        elif self.path is not None:                 # a failed load is a blank view: say so, and what to do
            p = self.path
            self.show_message(f"The report could not be loaded in the window ({p}). Press “Open in browser” to read it there.")
            self.path = p
            self._sync_buttons()
            self.title.setText(p.parent.parent.name)

    @staticmethod
    def _new_window(req) -> None:
        """A link that wants its own window: web links go to the system browser, nothing else is opened. The page is
        built from what a game left in its logs, so a file:, smb: or app-specific scheme must never reach the desktop."""
        url = req.requestedUrl()
        if url.scheme() in ("http", "https"):
            QDesktopServices.openUrl(url)

    def _crashed(self, status, code) -> None:
        """The web-engine process died (a grey or blank view). Try once more; after that, explain the usual fix."""
        print(f"wq report page: the web engine process ended ({status}, exit code {code})", file=sys.stderr, flush=True)
        self._crashes += 1
        p = self.path
        if p is not None and self._crashes <= 1:
            QTimer.singleShot(300, lambda: self.path == p and self.view.setUrl(QUrl.fromLocalFile(str(p))))
            return
        self.show_message("The built-in web view stopped working on this machine, so the report cannot be drawn here. "
                          "Press “Open in browser” (it is the same page). If it keeps happening, start wq with "
                          "QTWEBENGINE_CHROMIUM_FLAGS=--disable-gpu in the environment.")
        if p is not None:
            self.path = p

    def _stamp(self) -> int:
        try:
            return self.path.stat().st_mtime_ns if self.path is not None else 0
        except OSError:
            return 0

    def _check_file(self) -> None:
        """Reload when the watcher (wq-graph.py --watch) has rewritten the page, unless the reader is busy with it
        (typing, selecting text, dragging the graph, or Auto-refresh unticked)."""
        if self.path is None or not self.isVisible():
            return
        now = self._stamp()
        if not now or now == self._mtime:
            return
        if time.monotonic() - self._last_reload < 6:    # a live run rewrites the page every ~3 s: don't redraw it that often
            return
        path = self.path

        def done(busy):
            if not busy and self.path == path:
                self.reload()
        self.page.runJavaScript("!!(window.wqBusy && window.wqBusy())", done)

    def open_external(self) -> None:
        if self.path is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.path)))

    def set_theme(self, tokens: dict, mode: str, theme=None, font: str = "") -> None:
        """Dress the report in the app's theme. Injected before the page runs (no flash of the wrong colours),
        and applied to the page that is already open."""
        if self.view is None:
            return
        pl = theme_payload(tokens, mode, theme, font)
        self.page.setBackgroundColor(QColor(pl["vars"]["--bg"]))
        payload = json.dumps(pl)
        if self._script is not None:
            self.page.scripts().remove(self._script)
        sc = QWebEngineScript()
        sc.setName("wq-theme")
        sc.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
        sc.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
        sc.setSourceCode(f"window.__WQ_THEME={payload};")
        self.page.scripts().insert(sc)
        self._script = sc
        self.page.runJavaScript(f"window.wqTheme&&window.wqTheme({payload})")

    def _download(self, dl) -> None:                 # the page's JSON export
        name, _ = QFileDialog.getSaveFileName(self, "Save report data", str(Path.home() / dl.downloadFileName()))
        if not name:
            dl.cancel()
            return
        p = Path(name)
        dl.setDownloadDirectory(str(p.parent))
        dl.setDownloadFileName(p.name)
        dl.accept()

    def closeEvent(self, ev):
        if self.view is not None:                    # page before profile, or Qt warns on exit
            self.view.setPage(None)
            self.page.deleteLater()
        super().closeEvent(ev)

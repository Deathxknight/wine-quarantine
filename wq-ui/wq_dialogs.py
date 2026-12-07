"""Dialogs for wq-ui: add a game, pick /dev nodes to hide, pick the exe.
The checks behind them (name rules, exe discovery, /dev) are in wq_core."""
from __future__ import annotations

import os
import shutil
import signal
import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QTimer, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QProgressBar,
    QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

import wq_core as core

# any one of these programs unpacks the format
ARCHIVE_TOOLS = {".zip": ("unzip", "7z", "7zz", "7za"), ".rar": ("unrar",), ".7z": ("7z", "7zz", "7za"), ".tar": ("tar",),
                 ".gz": ("tar",), ".tgz": ("tar",), ".xz": ("tar",), ".txz": ("tar",), ".bz2": ("tar",),
                 ".tbz2": ("tar",), ".iso": ("7z", "7zz", "7za", "bsdtar")}


class _TypeDetector(QObject):
    """Carries the result of the type guess from its worker thread back to the dialog."""
    done = Signal(int, object, str)
    space = Signal(int, object)              # token, core.SpacePlan: will the source fit on the drive?
    written = Signal(int, int, bool)         # run token, bytes written so far, count was cut short


def _note(text: str = "", status: str | None = None, hint: bool = False) -> QLabel:
    lab = QLabel(text)
    lab.setWordWrap(True)
    if hint:
        lab.setObjectName("hint")
    if status:
        lab.setProperty("status", status)
    return lab


def _repolish(w: QWidget):
    w.style().unpolish(w)
    w.style().polish(w)


def start_in_own_group(p: QProcess, program: str, args: list[str]):
    """Start `program` in its own session so we can signal the whole tree."""
    if hasattr(p, "setChildProcessModifier"):
        p.setChildProcessModifier(lambda: os.setsid())
        p.start(program, args)
    else:                                   # older Qt, let setsid(1) do it
        p.start("setsid", [program, *args])


def kill_group(p: QProcess, sig=signal.SIGTERM):
    pid = int(p.processId())
    if pid <= 0:
        return
    try:
        os.killpg(pid, sig)
    except OSError:
        p.terminate()


# add a game
class NewGameDialog(QDialog):
    """Runs new-quarantine.sh or new-native.sh. With several candidate files the
    script would ask which one, so stdin is closed (it takes the first) and the
    main window offers the exe picker afterwards."""

    def __init__(self, qroot: Path, existing: set[str], parent=None):
        super().__init__(parent)
        self.qroot = Path(qroot)
        self.existing = set(existing)
        self.created_name: str | None = None
        self.proc: QProcess | None = None
        self._cancelled = False
        self.setWindowTitle("Add a quarantined game")
        self.setMinimumSize(660, 520)

        v = QVBoxLayout(self)
        form = QFormLayout()

        self.kind = QComboBox()
        self.kind.addItem("Auto-detect from the source", "auto")
        self.kind.addItem("Windows game (Wine / Proton)", "wine")
        self.kind.addItem("Native Linux game (shell script or binary)", "native")
        self.kind.currentIndexChanged.connect(self._type_changed)
        form.addRow("Type", self.kind)
        self.type_note = _note("", hint=True)
        form.addRow("", self.type_note)

        self.detected_kind: str | None = None        # what the guess came back with
        self.detected_why = ""
        self._detecting = False
        self._detect_token = 0
        self._detector = _TypeDetector(self)
        self._detector.done.connect(self._detected)
        self._detect_timer = QTimer(self)
        self._detect_timer.setSingleShot(True)
        self._detect_timer.setInterval(350)
        self._detect_timer.timeout.connect(self._start_detect)

        self.name = QLineEdit()
        self.name.setPlaceholderText("e.g. My Game")
        self.name.textChanged.connect(self._validate)
        form.addRow("Name", self.name)

        src_row = QWidget()
        h = QHBoxLayout(src_row)
        h.setContentsMargins(0, 0, 0, 0)
        self.source = QLineEdit()
        self.source.setPlaceholderText("Optional - a folder, an archive (.zip .rar .7z .tar.gz …), an .iso, or a single file")
        self.source.textChanged.connect(self._source_changed)
        self.b_file = QPushButton("File…")
        self.b_dir = QPushButton("Folder…")
        self.b_file.clicked.connect(self._pick_file)
        self.b_dir.clicked.connect(self._pick_dir)
        h.addWidget(self.source, 1)
        h.addWidget(self.b_file)
        h.addWidget(self.b_dir)
        form.addRow("Source", src_row)
        v.addLayout(form)

        self.note = _note("", "warn")
        v.addWidget(self.note)
        self.space_note = _note("", "warn")      # "this will not fit", worked out in the background
        self.space_note.hide()
        v.addWidget(self.space_note)
        v.addWidget(_note(
            "The source is copied or unpacked into <name>/game/; the original is left alone. An .iso is "
            "unpacked, never mounted. With no source you get an empty Windows quarantine. If several start "
            "files are found you pick one afterwards.", hint=True))

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setMaximumHeight(6)
        self.progress.hide()
        v.addWidget(self.progress)
        self.status_line = _note("", hint=True)  # step, size so far and time, while a game is being added
        self.status_line.hide()
        v.addWidget(self.status_line)

        self.log = QPlainTextEdit()
        self.log.setObjectName("console")
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(5000)
        self.log.setPlaceholderText("new-quarantine.sh output appears here")
        v.addWidget(self.log, 1)

        bar = QHBoxLayout()
        bar.addStretch(1)
        self.btn_close = QPushButton("Close")
        self.btn_close.clicked.connect(self._close_clicked)
        self.btn_create = QPushButton("Create")
        self.btn_create.setProperty("accent", True)
        self.btn_create.setDefault(True)
        self.btn_create.clicked.connect(self._create)
        bar.addWidget(self.btn_close)
        bar.addWidget(self.btn_create)
        v.addLayout(bar)

        self.plan = None                          # core.SpacePlan for the current source
        self._run_token = 0                       # tells this run's size readings from an old run's
        self._t0 = 0.0
        self._stage = ""
        self._written, self._written_cut, self._sizing = 0, False, False
        self._detector.space.connect(self._space_ready)
        self._detector.written.connect(self._written_ready)
        self._tick_timer = QTimer(self)
        self._tick_timer.setInterval(1000)
        self._tick_timer.timeout.connect(self._tick)

        self._refresh_type_note()
        self._validate()

    # -- input
    def _pick_file(self):
        f, _ = QFileDialog.getOpenFileName(
            self, "Game executable or archive", str(Path.home()),
            "Games and archives (*.exe *.bat *.sh *.AppImage *.iso *.zip *.rar *.7z *.tar *.tar.gz *.tgz *.tar.xz *.tar.bz2);;"
            "All files (*)")
        if f:
            self._set_source(f)

    def _pick_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Game folder", str(Path.home()))
        if d:
            self._set_source(d)

    def _set_source(self, path: str):
        self.source.setText(path)
        if not self.name.text().strip():
            stem = Path(path).stem if Path(path).is_file() else Path(path).name
            self.name.setText(stem.replace("_", " ").strip())

    def _effective_kind(self) -> str | None:
        sel = self.kind.currentData()
        if sel in ("wine", "native"):
            return sel
        if self.detected_kind:
            return self.detected_kind
        return "wine" if not self.source.text().strip() else None     # an empty quarantine stays Windows

    def _type_changed(self, *_):
        self._refresh_type_note()
        self._validate()

    def _source_changed(self, *_):
        self._detect_token += 1
        self.detected_kind, self.detected_why = None, ""
        self.plan = None
        self.space_note.hide()
        self._detecting = bool(self.source.text().strip())
        if self._detecting:
            self._detect_timer.start()
        else:
            self._detect_timer.stop()
        self._refresh_type_note()
        self._validate()

    def _start_detect(self):
        src, token = self.source.text().strip(), self._detect_token
        if not src:
            return

        def work():
            try:
                kind, why = core.detect_source_type(src)
            except Exception as e:                      # a bad guess must never break the dialog
                kind, why = None, f"could not inspect it ({e})"
            try:
                self._detector.done.emit(token, kind, why)
            except RuntimeError:                        # dialog closed while we were looking
                return
            try:                                        # counting a big folder takes a while: after the guess
                plan = core.plan_space(src, self.qroot)
                self._detector.space.emit(token, plan)
            except Exception:                           # advice only; never let it break the dialog
                pass
        threading.Thread(target=work, daemon=True).start()

    def _space_ready(self, token: int, plan):
        if token != self._detect_token:
            return                                      # the source changed since
        self.plan = plan
        self.space_note.setText(plan.warning)
        self.space_note.setVisible(bool(plan.warning))

    def _detected(self, token: int, kind, why: str):
        if token != self._detect_token:
            return                                      # the source changed since; ignore the stale answer
        self._detecting = False
        self.detected_kind, self.detected_why = kind, why
        self._refresh_type_note()
        self._validate()

    def _refresh_type_note(self):
        sel, src = self.kind.currentData(), self.source.text().strip()
        text, status = "", None
        if not src:
            if sel == "auto":
                text = "No source, so this will be an empty Windows quarantine. Pick Native Linux above for a Linux one."
        elif self._detecting:
            text = "Looking at the source…"
        elif self.detected_kind and sel == "auto":
            text = f"Detected: {core.TYPE_LABEL[self.detected_kind]} ({self.detected_why})."
        elif self.detected_kind and sel != self.detected_kind:
            text = (f"This looks like a {core.TYPE_LABEL[self.detected_kind]} ({self.detected_why}), "
                    f"but you chose {core.TYPE_LABEL[sel]}.")
            status = "warn"
        elif not self.detected_kind and sel == "auto":
            text = f"Couldn't tell the type: {self.detected_why or 'unknown'}. Choose one above."
            status = "warn"
        self.type_note.setText(text)
        self.type_note.setProperty("status", status or "")
        _repolish(self.type_note)
        self.type_note.setVisible(bool(text))

    def _validate(self) -> bool:
        err = core.validate_game_name(self.name.text(), self.existing, self.qroot)
        src = self.source.text().strip()
        if not err and src:
            sp = Path(src).expanduser()
            if not sp.exists():
                err = f"Source not found: {src}"
            elif sp.is_file():
                tools = ARCHIVE_TOOLS.get(sp.suffix.lower())
                if tools and not any(shutil.which(t) for t in tools):
                    err = (f"{sp.suffix} files need “{tools[0]}”" +
                           (f" (or {', '.join(tools[1:])})" if len(tools) > 1 else "") + ", which is not installed.")
        if self.name.text() == "":
            err = ""               # don't nag before the first keystroke
        if self.note.property("status") != "warn":     # a failure message was red; ordinary notes are not
            self.note.setProperty("status", "warn")
            _repolish(self.note)
        self.note.setText(err)
        self.note.setVisible(bool(err))
        ok = not err and bool(self.name.text().strip())
        if ok and self._effective_kind() is None:          # the guess failed or is still running
            ok = False
        self.btn_create.setEnabled(ok and self.proc is None)
        return ok

    # -- run
    def _set_busy(self, busy: bool):
        for w in (self.kind, self.name, self.source, self.b_file, self.b_dir):
            w.setEnabled(not busy)
        self.progress.setVisible(busy)
        self.btn_create.setEnabled(not busy and self._validate())
        self.btn_close.setText("Cancel" if busy else "Close")

    def _create(self):
        if not self._validate():
            return
        kind = self._effective_kind()
        script = (self.qroot / "wq-ui" / "new-native.sh" if kind == "native"
                  else self.qroot / "new-quarantine.sh")
        if not script.is_file():
            QMessageBox.critical(self, "Missing script", f"{script} not found.")
            return
        name = self.name.text()
        args = [name]
        src = self.source.text().strip()
        if src:
            args.append(str(Path(src).expanduser()))
        self.log.clear()
        how = "auto-detected" if self.kind.currentData() == "auto" and self.detected_kind else "chosen"
        self.log.appendPlainText(f"Type: {core.TYPE_LABEL[kind]} ({how})")
        self.log.appendPlainText(f"$ {script.name} {' '.join(repr(a) for a in args)}")
        self._run_token += 1
        self._t0, self._stage = time.time(), "Starting"
        self._written, self._written_cut, self._sizing = 0, False, False
        self.progress.setRange(0, 0)                    # busy until a size is known
        self.status_line.setText(core.setup_progress_text(self._stage, 0))
        self.status_line.show()
        self._tick_timer.start()
        p = QProcess(self)
        p.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        p.setWorkingDirectory(str(self.qroot))
        p.setStandardInputFile(os.devnull)
        p.readyReadStandardOutput.connect(self._read)
        p.finished.connect(lambda code, st, n=name: self._finished(n, code, st))
        p.errorOccurred.connect(self._error)
        self.proc = p
        self._cancelled = False
        self._set_busy(True)
        start_in_own_group(p, str(script), args)

    def _read(self):
        if self.proc is None:
            return
        text = bytes(self.proc.readAllStandardOutput()).decode("utf-8", "replace")
        for line in core.strip_ansi(text).replace("\r", "\n").split("\n"):
            if line.strip():
                self.log.appendPlainText(line)
                self._stage = core.setup_stage(line, self._stage)

    def _tick(self):
        """Once a second while a game is added: refresh the status line, and measure what has been
        written so far (in a thread, because counting a big tree takes a moment)."""
        if self.proc is None:
            self._tick_timer.stop()
            return
        self._show_progress()
        if self._sizing:
            return
        self._sizing = True
        token, target = self._run_token, self.qroot / self.name.text() / "game"

        def work():
            try:
                n, cut = core.dir_size(target, max_entries=400_000)
                self._detector.written.emit(token, n, cut)
            except Exception:
                pass
            finally:
                self._sizing = False
        threading.Thread(target=work, daemon=True).start()

    _AFTER_COPY = ("Looking for the start file", "Finishing up", "Scanning with ClamAV")

    def _copying(self) -> bool:
        """The copy or unpack is under way. The scripts print nothing while it runs, so the last line they
        printed (e.g. the one-time runtime setup) can be older than the copy itself."""
        return self._stage not in self._AFTER_COPY and (self._stage == "Copying or unpacking" or self._written > 0)

    def _written_ready(self, token: int, n: int, cut: bool):
        if token != self._run_token or self.proc is None:
            return
        self._written, self._written_cut = n, cut
        total = self.plan.need if (self.plan is not None and self.plan.exact) else 0
        if total > 0 and self._copying():
            if self.progress.maximum() != 1000:
                self.progress.setRange(0, 1000)
            self.progress.setValue(core.setup_permille(n, total))
        elif self.progress.maximum() != 0:
            self.progress.setRange(0, 0)                # the copy is over: the rest has no size
        self._show_progress()

    def _show_progress(self):
        total = self.plan.need if (self.plan is not None and self.plan.exact) else 0
        copying = self._copying()
        stage = "Copying or unpacking" if copying else self._stage
        self.status_line.setText(core.setup_progress_text(
            stage, time.time() - self._t0,
            self._written if copying else 0, total if copying else 0, self._written_cut and copying))

    def _error(self, err):
        if err == QProcess.ProcessError.FailedToStart:
            self.log.appendPlainText("could not start new-quarantine.sh (is it executable?)")
            self.proc = None
            self._tick_timer.stop()
            self.status_line.hide()
            self._set_busy(False)

    def _finished(self, name: str, code: int, status):
        self._read()
        self.proc = None
        self._tick_timer.stop()
        self.status_line.hide()
        self.progress.setRange(0, 0)
        ok = status == QProcess.ExitStatus.NormalExit and code == 0
        # exit 0 after a cancel means it was the ClamAV scan that was cancelled: the game exists
        if getattr(self, "_cancelled", False) and not ok:
            self.log.appendPlainText("\nCancelled. new-quarantine.sh removes the partly created folder itself.")
            self._set_busy(False)
            return
        if status == QProcess.ExitStatus.NormalExit and code == 0:
            self.created_name = name
            took = core._fmt_secs(time.time() - self._t0) if self._t0 else ""
            self.log.appendPlainText(f"\n✓ Created “{name}”" + (f" in {took}." if took else "."))
            self.btn_create.hide()
            self.btn_close.setText("Done")
            for w in (self.kind, self.name, self.source, self.b_file, self.b_dir):
                w.setEnabled(False)
            self.progress.hide()
        else:
            headline, advice = core.explain_setup_failure(code, self.log.toPlainText())
            self.log.appendPlainText(f"\n✗ {headline}\n   {advice}\n   (exit code {code}; nothing was kept)")
            self._set_busy(False)                       # this re-validates, which rewrites the note...
            self.note.setText(f"{headline} {advice}")   # ...so the explanation goes in afterwards
            self.note.setProperty("status", "bad")
            _repolish(self.note)
            self.note.show()

    def _close_clicked(self):
        if self.proc is not None:
            self._cancelled = True
            kill_group(self.proc)
            return
        if self.created_name:
            self.accept()
        else:
            self.reject()

    def reject(self):                     # Esc / window close button
        self._tick_timer.stop()
        if self.proc is not None:
            self._cancelled = True
            kill_group(self.proc)
            self.proc.waitForFinished(3000)
        super().reject()


# /dev picker
class DevicePickerDialog(QDialog):
    """Pick /dev nodes to hide. Essential ones aren't listed, risky ones get a note."""

    def __init__(self, already: set[str], parent=None):
        super().__init__(parent)
        self.already = set(already)
        self.setWindowTitle("Block /dev devices")
        self.setMinimumSize(640, 480)
        v = QVBoxLayout(self)
        v.addWidget(_note(
            "Hidden devices are removed from /dev inside the sandbox (--blacklist). Everything else stays "
            "visible. Careful with GPU and input nodes: the game loses them.", hint=True))

        top = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter, e.g. input, sd, hidraw…")
        self.search.textChanged.connect(self._filter)
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._fill)
        top.addWidget(self.search, 1)
        top.addWidget(refresh)
        v.addLayout(top)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Device", "Kind", "Note"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.itemDoubleClicked.connect(lambda *_: self.accept())
        v.addWidget(self.table, 1)

        row = QHBoxLayout()
        row.addWidget(QLabel("Or a path"))
        self.custom = QLineEdit()
        self.custom.setPlaceholderText("/dev/…")
        row.addWidget(self.custom, 1)
        v.addLayout(row)

        bar = QHBoxLayout()
        bar.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        self.ok = QPushButton("Block selected")
        self.ok.setProperty("accent", True)
        self.ok.clicked.connect(self.accept)
        bar.addWidget(cancel)
        bar.addWidget(self.ok)
        v.addLayout(bar)
        self._fill()

    def _fill(self):
        self.table.setRowCount(0)
        for path, kind, note in core.list_devices():
            r = self.table.rowCount()
            self.table.insertRow(r)
            blocked = path in self.already
            cells = [path, kind, "already blocked" if blocked else note]
            for c, text in enumerate(cells):
                it = QTableWidgetItem(text)
                if blocked:
                    it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsSelectable & ~Qt.ItemFlag.ItemIsEnabled)
                self.table.setItem(r, c, it)
        self._filter()

    def _filter(self):
        q = self.search.text().strip().lower()
        for r in range(self.table.rowCount()):
            hay = " ".join(self.table.item(r, c).text().lower() for c in range(3))
            self.table.setRowHidden(r, bool(q) and q not in hay)

    def chosen(self) -> list[str]:
        out: list[str] = []
        for r in sorted({i.row() for i in self.table.selectedItems()}):
            out.append(self.table.item(r, 0).text())
        c = self.custom.text().strip()
        if c and c not in out:
            out.append(c)
        return out


# executable picker
class ExePickerDialog(QDialog):
    def __init__(self, gamedir: Path, current: str = "", parent=None, note: str = "", runner: str = "wine"):
        super().__init__(parent)
        self.gamedir = Path(gamedir)
        self.runner = runner
        self.setWindowTitle(f"Executable for {self.gamedir.name}")
        self.setMinimumSize(520, 380)
        v = QVBoxLayout(self)
        v.addWidget(_note(note or "Choose the file that starts the game. Paths are relative to the game/ folder.",
                          hint=True))
        self.list = QListWidget()
        self.list.itemDoubleClicked.connect(lambda *_: self.accept())
        v.addWidget(self.list, 1)
        what = "start script or binary" if runner == "native" else ".exe"
        self.empty = _note(f"No {what} found in game/. Copy the game files into that folder, then use "
                           "“Other file…”.", "warn")
        v.addWidget(self.empty)

        bar = QHBoxLayout()
        other = QPushButton("Other file…")
        other.clicked.connect(self._other)
        bar.addWidget(other)
        bar.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        self.ok = QPushButton("Use this")
        self.ok.setProperty("accent", True)
        self.ok.clicked.connect(self.accept)
        bar.addWidget(cancel)
        bar.addWidget(self.ok)
        v.addLayout(bar)

        exes = core.find_exes(self.gamedir, runner)
        if current and current not in ("CHANGE_ME.exe", "CHANGE_ME.sh") and current not in exes:
            exes.insert(0, current)
        for e in exes:
            self.list.addItem(QListWidgetItem(e))
        for i in range(self.list.count()):
            if self.list.item(i).text() == current:
                self.list.setCurrentRow(i)
                break
        else:
            if self.list.count():
                self.list.setCurrentRow(0)
        self._sync()

    def _sync(self):
        self.empty.setVisible(self.list.count() == 0)
        self.ok.setEnabled(self.list.count() > 0)
        _repolish(self.empty)

    def _other(self):
        base = self.gamedir / "game"
        f, _ = QFileDialog.getOpenFileName(self, "Executable inside game/", str(base),
                                           "Start scripts and binaries (*.sh *.AppImage);;All files (*)"
                                           if self.runner == "native" else
                                           "Windows programs (*.exe);;All files (*)")
        if not f:
            return
        real_base = os.path.realpath(base)
        real_f = os.path.realpath(f)
        if not real_f.startswith(real_base + os.sep):
            QMessageBox.warning(self, "Outside game/",
                                "The executable has to be inside this game's game/ folder.")
            return
        rel = os.path.relpath(real_f, real_base)
        if not core.valid_exe_rel(rel):
            QMessageBox.warning(self, "Unsafe path", "That path is not allowed.")
            return
        for i in range(self.list.count()):
            if self.list.item(i).text() == rel:
                self.list.setCurrentRow(i)
                return
        self.list.insertItem(0, QListWidgetItem(rel))
        self.list.setCurrentRow(0)
        self._sync()

    def chosen(self) -> str | None:
        it = self.list.currentItem()
        return it.text() if it else None


class LutrisDialog(QDialog):
    """Name and stub for the Lutris entry of one game. exec() is Accepted for add/update; `removed` is set when
    the person chose Remove instead. The stub is the game's slug on lutris.net, which Lutris uses for its art.
    Typing the name searches lutris.net (WQ_LUTRIS_SEARCH=0 turns that off) and fills the Stub list."""

    def __init__(self, parent, game_name: str, gamedir: str, listed: bool, lutris_found: bool):
        super().__init__(parent)
        import wq_lutris
        self._L = wq_lutris
        saved = wq_lutris.read_registration(gamedir)
        self.removed = False
        self._token = 0
        self.setWindowTitle("Add to Lutris" if not listed else "Lutris entry")
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        form = QFormLayout()
        self.name_edit = QLineEdit(saved.get("NAME") or game_name)
        self.name_edit.setToolTip("The name Lutris shows for this game. Typing here searches lutris.net for its stub.")
        self.stub_combo = QComboBox()
        self.stub_combo.setEditable(True)
        self.stub_combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.stub_edit = self.stub_combo.lineEdit()
        self.stub_edit.setText(saved.get("STUB") or wq_lutris.slugify(game_name))
        self.stub_combo.setToolTip("The game's slug on lutris.net: the last part of lutris.net/games/<stub>. "
                                   "Pick a match from the list, or type it.")
        self.stub_combo.activated.connect(self._picked)
        form.addRow("Game name", self.name_edit)
        form.addRow("Stub", self.stub_combo)
        lay.addLayout(form)
        lay.addWidget(_note("The stub tells Lutris where to get the game's cover art: it is the last part of the game's "
                            "page on lutris.net (lutris.net/games/<stub>). Lutris starts the game through its wq launcher, "
                            "so the sandbox still applies.", hint=True))
        self.search_note = _note("", hint=True)
        lay.addWidget(self.search_note)
        self.status = _note("")
        lay.addWidget(self.status)
        row = QHBoxLayout()
        self.rm_btn = QPushButton("Remove from Lutris")
        self.rm_btn.setVisible(listed)
        self.rm_btn.setEnabled(lutris_found)
        self.rm_btn.clicked.connect(self._remove)
        row.addWidget(self.rm_btn)
        row.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        self.ok_btn = QPushButton("Update in Lutris" if listed else "Add to Lutris")
        self.ok_btn.setDefault(True)
        self.ok_btn.clicked.connect(self.accept)
        row.addWidget(cancel)
        row.addWidget(self.ok_btn)
        lay.addLayout(row)
        self._lutris_found = lutris_found
        self.name_edit.textChanged.connect(self._check)
        self.stub_edit.textChanged.connect(self._check)
        self._check()

        # lutris.net search, started a moment after the name stops changing
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(450)
        self._timer.timeout.connect(self._search)
        self.name_edit.textChanged.connect(lambda *_: self._timer.start())
        self._search_on = os.environ.get("WQ_LUTRIS_SEARCH", "1") != "0"
        self._found.connect(self._on_found)
        if self._search_on:
            self._timer.start()

    # --- lutris.net search: one request at a time, in a worker thread so the window never waits for it
    _found = Signal(int, object, str)             # token, results (or None), reason

    def _search(self):
        name = self.name_edit.text().strip()
        if not self._search_on or len(name) < 2:
            return
        self._token += 1
        token = self._token
        self.search_note.setText("Searching lutris.net…")

        def work():
            try:
                res, why = self._L.search(name), ""
            except Exception as e:                # LutrisError, or anything unexpected: never let a thread die silently
                res, why = None, str(e)
            try:
                self._found.emit(token, res, why)
            except RuntimeError:                  # the window was closed meanwhile
                pass
        threading.Thread(target=work, daemon=True).start()

    def _on_found(self, token: int, results, why: str):
        if token == self._token:                  # an older search is ignored; a newer one is on its way
            self._on_results(results, why)

    def _on_results(self, results, why: str = ""):
        """results: parsed matches, or None when lutris.net could not be searched (why: the reason)."""
        if results is None:
            self.search_note.setText(f"Could not search lutris.net ({why or 'unknown reason'}): type the stub by hand.")
            return
        keep = self.stub_edit.text()
        self.stub_combo.blockSignals(True)
        self.stub_combo.clear()
        for r in results:
            extra = ", ".join(x for x in (str(r["year"]) if r["year"] else "", *r["platforms"][:3]) if x)
            self.stub_combo.addItem(f"{r['name']}" + (f" ({extra})" if extra else "") + f"  —  {r['slug']}", r["slug"])
        self.stub_combo.setCurrentIndex(-1)
        self.stub_combo.setEditText(keep)
        self.stub_combo.blockSignals(False)
        self.search_note.setText(
            f"{len(results)} match{'es' if len(results) != 1 else ''} on lutris.net: open the Stub list to pick one."
            if results else "No match on lutris.net for that name: try a shorter name, or type the stub by hand.")

    def _picked(self, index: int):
        slug = self.stub_combo.itemData(index)
        if slug:
            self.stub_edit.setText(slug)

    def done(self, r):
        self._timer.stop()
        self._token += 1                          # a search still running is ignored
        super().done(r)

    def _check(self):
        name, stub = self.name_edit.text().strip(), self.stub_edit.text().strip().lower()
        msg = ""
        if not self._lutris_found:
            msg = "Lutris library not found (looked in ~/.local/share/lutris). Start Lutris once, then try again."
        elif not name:
            msg = "Enter the game's name."
        elif not self._L.valid_stub(stub):
            msg = "The stub can only use a-z, 0-9 and '-'."
        self.status.setText(msg)
        self.ok_btn.setEnabled(not msg)

    def _remove(self):
        self.removed = True
        self.accept()

    def values(self) -> tuple[str, str]:
        return self.name_edit.text().strip(), self.stub_edit.text().strip().lower()

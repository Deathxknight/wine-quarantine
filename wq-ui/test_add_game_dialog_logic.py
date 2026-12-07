#!/usr/bin/env python3
"""The add-game dialog's behaviour (space warning, live progress, failure message), run against a stand-in
for Qt so it needs no PySide6 and no display. It drives the real NewGameDialog methods."""
import os, sys, types, tempfile, time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# ---- a minimal stand-in for the Qt classes wq_dialogs imports
class _Meta(type):
    def __getattr__(cls, name):
        return _Any()
class _Any(metaclass=_Meta):
    def __init__(self, *a, **k): pass
    def __call__(self, *a, **k): return _Any()
    def __getattr__(self, name): return _Any()
class Signal:
    def __init__(self, *types): self.slots = []
    def __set_name__(self, owner, name): self.name = "_sig_" + name
    def __get__(self, obj, owner=None):
        if obj is None: return self
        bound = obj.__dict__.get(self.name)
        if bound is None:
            bound = obj.__dict__[self.name] = _Bound()
        return bound
class _Bound:
    def __init__(self): self.slots = []
    def connect(self, f): self.slots.append(f)
    def emit(self, *a):
        for f in self.slots: f(*a)
def _stub(name, **attrs):
    m = types.ModuleType(name)
    m.__getattr__ = lambda n: type(n, (_Any,), {})        # any other class name: an inert class
    for k, v in attrs.items(): setattr(m, k, v)
    sys.modules[name] = m
    return m
class QObject(_Any): pass
class QTimer(_Any):
    def __init__(self, *a): self.running = False
    def start(self, *a): self.running = True
    def stop(self): self.running = False
class QDialog(QObject): pass
_stub("PySide6")
_stub("PySide6.QtCore", QObject=QObject, QTimer=QTimer, Signal=Signal)
_stub("PySide6.QtWidgets", QDialog=QDialog)
sys.modules["PySide6"].QtCore = sys.modules["PySide6.QtCore"]
sys.modules["PySide6"].QtWidgets = sys.modules["PySide6.QtWidgets"]
import wq_dialogs as D
import wq_core as core

passed = failed = 0
def eq(name, got, want):
    global passed, failed
    if got == want: passed += 1
    else: failed += 1; print(f"FAIL: {name}\n   got  {got!r}\n   want {want!r}")
def has(name, hay, *needles):
    global passed, failed
    miss = [n for n in needles if n.lower() not in hay.lower()]
    if not miss: passed += 1
    else: failed += 1; print(f"FAIL: {name}: missing {miss} in {hay!r}")

class Label:
    def __init__(self): self.t, self.vis, self.props = "", False, {}
    def setText(self, t): self.t = t
    def text(self): return self.t
    def setVisible(self, v): self.vis = bool(v)
    def show(self): self.vis = True
    def hide(self): self.vis = False
    def setProperty(self, k, v): self.props[k] = v
    def property(self, k): return self.props.get(k)
class Bar:
    def __init__(self): self.lo, self.hi, self.val = 0, 0, 0
    def setRange(self, a, b): self.lo, self.hi = a, b
    def maximum(self): return self.hi
    def setValue(self, v): self.val = v
    def setVisible(self, v): pass
    def hide(self): pass
    def show(self): pass
class Log:
    def __init__(self): self.lines = []
    def appendPlainText(self, t): self.lines.append(t)
    def toPlainText(self): return "\n".join(self.lines)
class Line:
    def __init__(self, t=""): self.t = t
    def text(self): return self.t
    def __getattr__(self, n): return lambda *a, **k: None
class Timer:
    running = False
    def start(self): self.running = True
    def stop(self): self.running = False
class Any:
    def __getattr__(self, n): return lambda *a, **k: None
class FakeProc:
    def __init__(self, out=b""): self.out = out
    def readAllStandardOutput(self): o, self.out = self.out, b""; return o

D._repolish = lambda w: None             # styling is not under test
T = Path(tempfile.mkdtemp())
(T / "src").mkdir(); (T / "src" / "a.bin").write_bytes(b"x" * 4000)

def make(name="G", source=""):
    d = D.NewGameDialog.__new__(D.NewGameDialog)
    d.qroot, d.existing = T, set()
    d.note, d.space_note, d.status_line = Label(), Label(), Label()
    d.progress, d.log = Bar(), Log()
    d.name, d.source = Line(name), Line(source)
    d.kind = Any(); d.b_file = d.b_dir = d.btn_close = Any()
    d.btn_create = Any(); d.btn_create.hide = lambda: None
    d._detector = D._TypeDetector()
    d._tick_timer = Timer()
    d.proc = None; d.plan = None; d._run_token = 0; d._t0 = 0.0; d._stage = ""
    d._written, d._written_cut, d._sizing = 0, False, False
    d._detect_token = 0; d._cancelled = False; d.created_name = None
    d._detector.space.connect(d._space_ready)
    d._detector.written.connect(d._written_ready)
    d._validate = lambda: True            # name rules are core's job, tested elsewhere
    d._effective_kind = lambda: "wine"
    d._set_busy = lambda b: None
    return d

# 1. a space warning shows for the current source and is ignored for an old one
d = make()
plan = core.SpacePlan(need=10, exact=True, free=5, warning="Not enough room: ...")
d._space_ready(1, plan)
eq("stale space result is ignored", (d.space_note.vis, d.plan), (False, None))
d._detect_token = 1
d._space_ready(1, plan)
eq("current space result is shown", (d.space_note.vis, d.space_note.t), (True, "Not enough room: ..."))
d._space_ready(1, core.SpacePlan(need=10, exact=True, free=999))
eq("a plan with no warning hides it", d.space_note.vis, False)

# 2. progress: a folder copy of known size drives a real bar
d = make(); d.proc = FakeProc(); d._run_token = 1; d._t0 = time.time() - 80
d.plan = core.SpacePlan(need=4000, exact=True, free=10**9)
d._stage = "Copying or unpacking"
d._written_ready(1, 1000, False)
eq("bar switched to 0..1000", (d.progress.lo, d.progress.hi), (0, 1000))
eq("bar at 25%", d.progress.val, 250)
has("status shows size, total and time", d.status_line.t, "Copying or unpacking", "1000 B of", "1:2")
d._written_ready(1, 4000, False)
eq("bar never reaches 100% while the scan is still to come", d.progress.val, 990)
d._written_ready(0, 1, False)
eq("an old run's reading is ignored", d.progress.val, 990)

# 3. an archive has no known total: bar stays busy, text says 'written'
d = make(); d.proc = FakeProc(); d._run_token = 1; d._t0 = time.time() - 5
d.plan = core.SpacePlan(need=2000, exact=False, free=10**9); d._stage = "Copying or unpacking"
d.progress.setRange(0, 0)
d._written_ready(1, 123456, False)
eq("archive: bar stays busy", (d.progress.lo, d.progress.hi), (0, 0))
has("archive: 'written' wording", d.status_line.t, "written", "KB")

# 4. one-time runtime line printed before a silent copy must not hide that it is copying
d = make(); d.proc = FakeProc(); d._run_token = 1; d._t0 = time.time()
d._stage = "Preparing the Windows runtime (first time only)"
d.plan = core.SpacePlan(need=4000, exact=True, free=10**9)
d._written_ready(1, 2000, False)
has("copy detected despite the older stage line", d.status_line.t, "Copying or unpacking", "of")

# 5. after the copy the bar goes back to busy and the byte count disappears
d._stage = "Scanning with ClamAV"
d._written_ready(1, 4000, False)
eq("post-copy: busy bar", d.progress.hi, 0)
has("post-copy: names the scan", d.status_line.t, "Scanning with ClamAV"); eq("post-copy: no byte count", "B of" in d.status_line.t, False)

# 6. reading lines moves the stage
d = make(); d.proc = FakeProc(b"Setting up quarantine for 'G'...\nScanning for .exe files...\n")
d._read()
eq("stage follows the script's output", d._stage, "Looking for the start file")

# 7. failure: the explanation is shown, in red, after the form re-validates
d = make(); d.proc = FakeProc(); d._t0 = time.time()
d.log.appendPlainText("wq: unpacking stopped: the disk is down to 2 GB free (WQ_EXTRACT_MIN_FREE_GB).")
order = []
d._set_busy = lambda b: (order.append("busy"), d.note.setText(""))      # validation wipes the note, as it really does
class NS: NormalExit = 1
D.QProcess.ExitStatus = NS
d._finished("G", 98, NS.NormalExit)
has("failure note is set", d.note.t, "stopped", "2 GB free")
eq("failure note is visible and red", (d.note.vis, d.note.props.get("status")), (True, "bad"))
has("log carries the explanation", d.log.toPlainText(), "✗", "exit code 98", "nothing was kept")
eq("timer stopped, status line hidden", (d._tick_timer.running, d.status_line.vis), (False, False))

# 8. success reports how long it took
d = make(); d.proc = FakeProc(); d._t0 = time.time() - 75
d._finished("G", 0, NS.NormalExit)
has("success message with duration", d.log.toPlainText(), "Created “G” in 1:1")
eq("created_name set", d.created_name, "G")

# 9. the main window explains a launch that dies at once (the method is pulled out of wq_ui.py's source,
#    because importing the whole window needs real Qt)
import ast
_src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "wq_ui.py"), encoding="utf-8").read()
_fn = next(n for n in ast.walk(ast.parse(_src)) if isinstance(n, ast.FunctionDef) and n.name == "_explain_early_failure")
_shown, _status = [], []
class _MB:
    @staticmethod
    def warning(parent, title, text): _shown.append((title, text))
class _QT:
    @staticmethod
    def singleShot(ms, f): f()
_ns = {"time": time, "core": core, "QTimer": _QT, "QMessageBox": _MB}
exec(compile(ast.Module([_fn], []), "wq_ui.py", "exec"), _ns)
class _Win:
    console, _s = Log(), _status
    def statusBar(self): return type("S", (), {"showMessage": lambda s, m, t=0: _status.append(m)})()
_Win._explain_early_failure = _ns["_explain_early_failure"]
w = _Win()
info = lambda tail, age=3: {"t0": time.time() - age, "tail": tail}

w._explain_early_failure("G", 1, info(["FATAL: no Proton build found. See config.sh."]), False)
eq("early failure: dialog shown", len(_shown), 1)
has("early failure: names the game and cause", _shown[0][0] + _shown[0][1], "G did not start", "Proton", "install.sh")
has("early failure: status bar", _status[-1], "did not start")

n = len(_shown)
w._explain_early_failure("G", 0, info(["FATAL: no Proton build found."]), False);       eq("exit 0: silent", len(_shown), n)
w._explain_early_failure("G", 1, info(["FATAL: no Proton build found."]), True);        eq("you pressed Stop: silent", len(_shown), n)
w._explain_early_failure("G", 1, info(["FATAL: no Proton build found."], age=600), False); eq("ran for 10 min: silent", len(_shown), n)
w._explain_early_failure("G", 1, info(["wine: unhandled page fault"]), False);          eq("the game's own crash: silent", len(_shown), n)
w._explain_early_failure("G", 1, {}, False);                                            eq("no record of the run: silent", len(_shown), n)
w._explain_early_failure("G", 127, info([]), False);                                    eq("never started: dialog", len(_shown), n + 1)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)

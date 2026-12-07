#!/usr/bin/env python3
"""What the add-game dialog tells the person: failure explanations, the space check, progress text.
No Qt needed."""
import os, sys, tempfile
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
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

# ---- failures, using the real wording of lib-extract.sh and the scripts
log = ("Setting up quarantine for 'Big'...\n"
       "wq: unpacking stopped: the unpacked files passed the 200 GB limit (WQ_EXTRACT_MAX_GB).\n"
       "wq: this can be a decompression bomb. Raise WQ_EXTRACT_MAX_GB in config.local.sh only for an archive you expect to be that big.\n"
       "Error: could not unpack the .zip with unzip.\nSetup failed (rc=1), removing /x/Big\n")
h, a = core.explain_setup_failure(1, log)
has("bomb headline names the limit", h, "stopped", "200 GB", "WQ_EXTRACT_MAX_GB")
has("bomb advice", a, "bomb", "Nothing was kept")
eq("bomb by exit code alone", core.explain_setup_failure(98, "")[0].startswith("Unpacking was stopped"), True)

h, a = core.explain_setup_failure(1, "cp: error writing '/x/game/a.pak': No space left on device\n")
has("disk full", h, "ran out of space"); has("disk full advice", a, "Free up space")

h, a = core.explain_setup_failure(1, "wq: cannot set up the sandbox for unpacking, so nothing was unpacked.\n")
has("jail failed", h, "would not start"); has("jail advice points at the doctor", a, "--doctor")
eq("jail by code", core.explain_setup_failure(97, "")[0], h)

h, a = core.explain_setup_failure(1, "FATAL: not loading /q/config.local.sh: it is writable by everyone.\n")
has("config refused", h, "config.local.sh"); has("config fix", a, "chmod go-w")

h, a = core.explain_setup_failure(1, "ERROR: sandbox dependencies missing or misconfigured:\n  - firejail 0.9.60 is older\n")
has("deps", h, "missing"); has("deps advice", a, "install.sh")

has("exists", core.explain_setup_failure(1, "Error: /q/Game already exists.\n")[0], "already exists")
has("bad name", core.explain_setup_failure(1, "Error: invalid game name '_x'\n")[0], "not allowed")
has("source gone", core.explain_setup_failure(1, "Error: source '/a/b.zip' not found.\n")[0], "gone")
has("tool missing", core.explain_setup_failure(1, "Error: 'unrar' is required for this archive.\n")[0], "not installed")
has("tool missing 2", core.explain_setup_failure(1, "Error: an .iso needs 7z (p7zip) or bsdtar (libarchive), and neither is installed.\n")[0], "not installed")
has("damaged", core.explain_setup_failure(1, "Error: could not unpack the .zip with 7z.\n")[0], "could not be unpacked")
has("perm", core.explain_setup_failure(1, "mkdir: cannot create directory: Permission denied\n")[0], "could not be written")

h, a = core.explain_setup_failure(3, "something\nError: the frobnicator exploded\n")
eq("unknown Error: line is surfaced", h, "the frobnicator exploded.")
h, a = core.explain_setup_failure(5, "")
eq("nothing known", h, "Setup failed (exit code 5).")
has("ansi is ignored", core.explain_setup_failure(1, "\x1b[31mError:\x1b[0m x\nNo space left on device")[0], "ran out of space")

# ---- space plan
T = Path(tempfile.mkdtemp())
(T / "g").mkdir(); (T / "g" / "a.bin").write_bytes(b"x" * 5000)
p = core.plan_space(T / "g", T)
eq("folder is exact", (p.exact, p.need), (True, 5000)); eq("plenty of room: no warning", p.warning, "")
(T / "f.exe").write_bytes(b"y" * 100)
eq("single file exact", core.plan_space(T / "f.exe", T).need, 100)
(T / "a.zip").write_bytes(b"z" * 1000)
pz = core.plan_space(T / "a.zip", T)
eq("zip is a guess, 2x", (pz.exact, pz.need), (False, 2000))
(T / "d.iso").write_bytes(b"i" * 1000)
eq("iso is 1x and exact", (core.plan_space(T / "d.iso", T).exact, core.plan_space(T / "d.iso", T).need), (True, 1000))
eq("missing source: empty plan", core.plan_space(T / "nope", T).warning, "")

_real = core.shutil.disk_usage
G = 1024 ** 3
def fake(free):
    class U: total = 100 * G; used = 0
    U.free = free
    return lambda p: U
core.shutil.disk_usage = fake(1000)               # 1000 bytes free
w = core.plan_space(T / "g", T).warning
has("folder bigger than free space", w, "Not enough room", "free up space")
w = core.plan_space(T / "a.zip", T).warning
has("archive may not fit", w, "probably unpack", "may run out")
core.shutil.disk_usage = fake(int(1.5 * G))
has("nearly nothing free", core.plan_space(T / "g", T).warning, "only")
core.shutil.disk_usage = fake(50 * G)
eq("50 GB free is fine", core.plan_space(T / "g", T).warning, "")
core.shutil.disk_usage = _real

# ---- stages and progress text
eq("stage: copy", core.setup_stage("Setting up quarantine for 'X'..."), "Copying or unpacking")
eq("stage: exe search", core.setup_stage("Scanning for .exe files..."), "Looking for the start file")
eq("stage: native search", core.setup_stage("Looking for something to start..."), "Looking for the start file")
eq("stage: clam", core.setup_stage("ClamAV: clamscan (ClamAV 1.4)"), "Scanning with ClamAV")
eq("stage: umu", core.setup_stage("Bootstrapping umu data at /x..."), "Preparing the Windows runtime (first time only)")
eq("stage: unrelated line keeps the stage", core.setup_stage("  something odd", "Copying or unpacking"), "Copying or unpacking")
eq("stage: nothing known", core.setup_stage("hello"), "Working")
eq("progress, known total", core.setup_progress_text("Copying or unpacking", 80, 3 * G, 12 * G), "Copying or unpacking · 3.0 GB of 12.0 GB · 1:20")
eq("progress, unknown total", core.setup_progress_text("Copying or unpacking", 5, 2 * G), "Copying or unpacking · 2.0 GB written · 5s")
eq("progress, nothing written yet", core.setup_progress_text("Working", 3), "Working · 3s")
eq("progress, truncated count", core.setup_progress_text("x", 1, G, 0, True), "x · 1.0 GB+ written · 1s")
eq("permille midway", core.setup_permille(5, 10), 500)
eq("permille never hits 1000", core.setup_permille(10, 10), 990)
eq("permille unknown total", core.setup_permille(5, 0), 0)

# ---- a launch that dies at once
L = core.explain_launch_failure
eq("game output only: nothing to say", L(1, "Wine: err:module:import_dll Library X not found\n"), None)
eq("no output, code 1: nothing to say", L(1, ""), None)
has("never started", L(127, "")[0], "could not be started")
has("config refused", L(1, "FATAL: not loading /q/config.local.sh: it is a symlink.\n")[0], "config.local.sh")
h, a = L(1, "ERROR: sandbox dependencies missing or misconfigured:\n  - umu-run not found (set LUTRIS_UMU)\n  - no Proton build found (run ./install.sh)\n\nSet the paths in x\n")
has("deps lists the items", h, "umu-run not found", "no Proton build found"); has("deps advice", a, "install.sh")
has("firejail start", L(1, "FATAL: firejail failed to start (or sandbox verification aborted), exit code 1\n")[0], "could not start")
has("firejail options", L(1, "wq: firejail refused these options (exit 1):\n  --foo\n")[0], "rejected")
has("proton", L(1, "FATAL: no Proton build found. See config.sh.\n")[0], "Proton")
has("prefix", L(1, "FATAL: bootstrap did not create the prefix. Last lines of x:\n")[0], "prefix")
has("exe unset", L(1, "Error: set EXE= in /q/G/game.conf first\n")[0], "no start file")
has("exe missing", L(1, "Error: exe not found: /q/G/game/a.exe\n")[0], "missing")
has("exe symlink", L(1, "Error: the exe is a symlink that points outside game/\n")[0], "outside")
has("wrong type", L(1, "Error: G is not a native game (no RUNNER=native in game.conf)\n")[0], "other type")
has("program missing", L(1, "FATAL: firejail is not installed\n")[0], "firejail")
has("ansi ignored", L(1, "\x1b[31mFATAL: no Proton build found.\x1b[0m\n")[0], "Proton")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)

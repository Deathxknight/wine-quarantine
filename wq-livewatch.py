#!/usr/bin/env python3
"""wq-livewatch: checks that run WHILE a Windows (Wine/Proton) game is running.

monitor.sh already watches process names and a few folders. This adds what it could not see:

  drops     files written where a Windows dropper writes them: AppData, Temp, ProgramData, Users\\Public, the
            Tasks and drivers folders and the sub-folders of the game folder. Executables and scripts, and a PE or ELF
            file saved under a harmless extension (payload.tmp, logo.png).
  modules   what each process of the sandbox has loaded right now (/proc/<pid>/maps): an executable mapped from a
            temporary folder or from a file that has since been deleted. Unlike the process poll this still sees a
            DLL that was loaded by a process that has already gone quiet.
  procs     a fast look at the process tree (about 3x a second) for the same suspicious program names monitor.sh judges
            (powershell, mshta, certutil, ...). monitor.sh polls every couple of seconds and only judges a process it has
            seen twice, so a loader that starts one, runs it and lets it exit is never inspected. This sees it.
  registry  persistence entries in user.reg / system.reg compared with how they were when the run started: a new
            Run / RunOnce key, an Image File Execution Options debugger, AppInit_DLLs, a Winlogon Shell/Userinit
            change, ... It names the key and the value, which the "hive modified" rule cannot.

Findings can also be scored: with --score-file each kind of finding adds points (5 for an ALERT, 1-2 for the milder ones,
each kind once) to the run's .run-score, which the next pre-launch scan reads, exactly like monitor.sh's own scored alerts.

Output is one event per line on stdout:  LEVEL<TAB>message  (ALERT, WARN or INFO). monitor.sh reads it and calls
its own log(), so an ALERT kills the sandbox exactly as the other rules do. Only clear persistence signals are ALERT;
the heuristics are WARN, because a game can legitimately unpack a DLL to Temp.

Everything that comes from the game (file names, registry data, process names) is untrusted: it is made printable
before it is written, so it cannot forge a line, and files are only ever opened without following links and without
blocking (a FIFO named payload.tmp must not hang the monitor).

Usage (monitor.sh does this):
  wq-livewatch.py --prefix PREFIX --game GAMEBIN --root-pid PID [--interval 3] [--fresh]
                  [--checks drops,modules,registry,procs] [--proc-level warn|alert] [--proc-re REGEX]
                  [--proc-interval 0.3] [--score-file FILE]
Exits when PID is gone, or when its output pipe is closed.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time

EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".sys"}
# .js and .lnk/.url are left out on purpose: Electron/CEF launchers write thousands of .js files to AppData, and
# installers write shortcuts. The top-level rules in monitor.sh still treat them as suspicious in the game folder.
SCRIPT_EXT = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".scf", ".inf",
              ".msc", ".job"}
MODULE_EXT = {".dll", ".exe", ".so", ".drv", ".ocx", ".cpl", ".ax", ".sys", ".scr"}
MAX_HIVE = 64 * 1024 * 1024
WARN_CAP = 25                      # per check: a first-run unpack can write thousands of files


# ---------------------------------------------------------------- output
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def clean(s, limit: int = 300) -> str:
    """Printable, single-line text: control characters, bidi overrides and zero-width characters become \\xNN
    / \\uNNNN, so a file called 'x\\nALERT\\tfake' cannot become a second event, and 'photo<RLO>gpj.exe' shows."""
    s = str(s).encode("utf-8", "backslashreplace").decode("utf-8")
    s = _CTRL.sub(lambda m: "\\x%02x" % ord(m.group()) if ord(m.group()) < 256 else "\\u%04x" % ord(m.group()), s)
    return s if len(s) <= limit else s[:limit] + "..."


# points a kind of finding adds to the game's score (each kind once per run; the launch limit is 5). An ALERT is always 5.
KIND_POINTS = {"exec": 1, "script": 1, "driver": 1, "disguised": 2, "temp": 1, "deleted": 1, "reg_service": 1, "proc": 1}


class Scorer:
    """Appends '<kind> <points>' lines to the run-score file, once per kind (see runtime_run_score in lib-runtime.sh)."""

    def __init__(self, path: str | None):
        self.path = path
        self.done: set[str] = set()

    def add(self, kind: str, level: str) -> None:
        if not self.path or kind in self.done:
            return
        self.done.add(kind)
        pts = 5 if level == "ALERT" else KIND_POINTS.get(kind, 1)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644)
            try:
                os.write(fd, f"live_{kind} {pts}\n".encode())
            finally:
                os.close(fd)
        except OSError:
            pass


class Out:
    def __init__(self, stream=None, scorer: Scorer | None = None):
        self.stream = stream or sys.stdout
        self.scorer = scorer or Scorer(None)
        self.lock = threading.Lock()
        self.count: dict[str, int] = {}
        self.suppressed: dict[str, int] = {}

    def emit(self, level: str, msg: str) -> None:
        with self.lock:
            try:
                self.stream.write(f"{level}\t{clean(msg)}\n")
                self.stream.flush()
            except (BrokenPipeError, ValueError):
                os._exit(0)                       # monitor.sh is gone: nobody is listening

    def finding(self, group: str, level: str, kind: str, msg: str) -> None:
        """A scored finding: it always counts towards the score, but only the first WARN_CAP WARNs are listed."""
        self.scorer.add(kind, level)
        self.capped(group, level, msg)

    def capped(self, group: str, level: str, msg: str) -> None:
        """WARNs of one check: the first WARN_CAP are listed, the rest only counted (ALERTs are never capped)."""
        if level != "WARN":
            return self.emit(level, msg)
        n = self.count.get(group, 0) + 1
        self.count[group] = n
        if n <= WARN_CAP:
            self.emit(level, msg)
        else:
            self.suppressed[group] = self.suppressed.get(group, 0) + 1


# ---------------------------------------------------------------- where is this path?
class Ctx:
    def __init__(self, prefix: str, game: str | None):
        self.prefix = prefix.rstrip("/")
        self.drive = self.prefix + "/drive_c"
        self.game = game.rstrip("/") if game else None
        self.ready_file = ""

    def signal_ready(self) -> None:
        """monitor.sh waits for this file before it starts the decoy-folder watch: inotifywait -r opens every folder
        while it sets its watches up, and that is not the program listing the decoy folders."""
        if self.ready_file:
            try:
                open(self.ready_file, "w").close()
            except OSError:
                pass

    def where(self, path: str) -> str | None:
        """A label for the places that matter, or None for everywhere else."""
        if self.game and (path == self.game or path.startswith(self.game + "/")):
            return "game folder"
        if not path.startswith(self.drive + "/"):
            return None
        parts = [p.lower() for p in path[len(self.drive) + 1:].split("/") if p]
        if not parts:
            return None
        if ("start menu" in parts and "startup" in parts[parts.index("start menu"):]) or parts[0:1] == ["users"] and parts[2:3] == ["startup"]:
            return "startup"                      # monitor.sh's own Startup rule already covers these
        if parts[0] == "windows":
            sub = parts[1:3]
            if sub[:1] == ["temp"]:
                return "temp"
            if sub[:1] == ["tasks"] or sub == ["system32", "tasks"]:
                return "tasks"
            if sub == ["system32", "drivers"]:
                return "drivers"
            return None
        if parts[0] == "temp":
            return "temp"
        if parts[0] == "programdata":
            return "ProgramData"
        if parts[0] == "users":
            if parts[2:3] == ["temp"] or parts[2:5] == ["appdata", "local", "temp"]:
                return "temp"
            if parts[2:3] == ["appdata"]:
                return "AppData"
            if parts[1:2] == ["public"]:
                return "Public"
            return "user folder"
        return None


# ---------------------------------------------------------------- dropped files
def sniff(path: str) -> str | None:
    """'pe' / 'elf' / None from the first bytes of a regular file. Never follows a final symlink and never blocks
    on a FIFO or device the game might have created under a normal-looking name."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 64:
            return None
        head = os.read(fd, 4)
    except OSError:
        return None
    finally:
        os.close(fd)
    if head[:2] == b"MZ":
        return "pe"
    if head == b"\x7fELF":
        return "elf"
    return None


def classify_drop(ctx: Ctx, event: str, path: str, sniffer=sniff):
    """(level, kind, message) for one inotify event, or None when it is nothing."""
    ev = set(event.upper().split(","))
    if "ISDIR" in ev or not ev & {"CREATE", "MOVED_TO", "CLOSE_WRITE"}:
        return None
    label = ctx.where(path)
    if label in (None, "startup"):
        return None
    ext = os.path.splitext(path)[1].lower()
    created = bool(ev & {"CREATE", "MOVED_TO"})
    if label == "tasks":
        return "ALERT", "tasks", f"Scheduled task file written: {path} ({event})"
    if label == "drivers":
        return ("WARN", "driver", f"Driver file written: {path} ({event})") if ext == ".sys" else None
    if ext in EXEC_EXT:
        if label == "game folder" and not created:          # a patcher rewriting its own DLL is not news
            return None
        return "WARN", "exec", f"Executable written to {label}: {path} ({event})"
    if ext in SCRIPT_EXT:
        return "WARN", "script", f"Script written to {label}: {path} ({event})"
    if ev & {"CLOSE_WRITE", "MOVED_TO"}:                    # content is only complete after the write is closed
        kind = sniffer(path)
        shown = ext or "no extension"
        if kind == "pe":
            return "WARN", "disguised", f"Windows executable saved as {shown} in {label}: {path} ({event})"
        if kind == "elf":
            return "WARN", "disguised", f"Linux executable (ELF) saved as {shown} in {label}: {path} ({event})"
    return None


def parse_event_line(line: str):
    """'CLOSE_WRITE,CLOSE|/a/b' -> ('CLOSE_WRITE,CLOSE', '/a/b'). The event comes first because a file name can
    hold '|' but an event name cannot. A line that is the tail of a file name containing a newline is dropped."""
    event, sep, path = line.rstrip("\n").partition("|")
    if not sep or not re.fullmatch(r"[A-Z_]+(?:,[A-Z_]+)*", event) or not path.startswith("/"):
        return None
    return event, path


EXCLUDE = (r"(^|/)(GPUCache|Code Cache|DawnCache|Crashpad|shader_cache|mesa_shader_cache[^/]*|"
           r"\.dxvk-cache[^/]*|nv-shaders?|NVIDIA Corporation/NV_Cache)(/|$)")


def watch_paths(ctx: Ctx) -> list[str]:
    cands = [ctx.drive + "/users", ctx.drive + "/ProgramData", ctx.drive + "/Temp", ctx.drive + "/windows/Temp",
             ctx.drive + "/windows/Tasks", ctx.drive + "/windows/system32/Tasks",
             ctx.drive + "/windows/system32/drivers"]
    if ctx.game:
        cands.append(ctx.game)
    return [c for c in cands if os.path.isdir(c)]


def handle_event(ctx: Ctx, out: Out, seen: set, line: str, sniffer=sniff) -> None:
    ev = parse_event_line(line)
    if ev is None:
        return
    event, path = ev
    if ctx.game and os.path.dirname(path) == ctx.game:
        return                                              # the top of the game folder is monitor.sh's own rule
    res = classify_drop(ctx, event, path, sniffer)
    if res is None:
        return
    level, kind, msg = res
    key = (kind, path)
    if key in seen:
        return
    if len(seen) < 50000:                                   # a game writing millions of files must not grow this forever
        seen.add(key)
    out.finding("drops", level, kind, msg)


def drops_thread(ctx: Ctx, out: Out, stop: threading.Event, holder: dict) -> None:
    exe = shutil.which("inotifywait")
    paths = watch_paths(ctx)
    if exe is None:
        out.emit("WARN", "inotifywait not found: dropped-file watching in AppData/Temp/ProgramData is OFF for this run")
        ctx.signal_ready()
        return
    if not paths:
        out.emit("INFO", "livewatch: no AppData/Temp/ProgramData folder exists yet in this prefix; nothing to watch for drops")
        ctx.signal_ready()
        return
    cmd = [exe, "-m", "-r", "-e", "create", "-e", "moved_to", "-e", "close_write",
           "--exclude", EXCLUDE, "--format", "%e|%w%f", *paths]
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             encoding="utf-8", errors="surrogateescape")
    except OSError as e:
        out.emit("WARN", f"could not start inotifywait for dropped-file watching: {e}")
        ctx.signal_ready()
        return
    holder["p"] = p

    def _stderr() -> None:   # "Watches established." (or a failure) means the set-up walk is over
        try:
            for err in p.stderr:
                if "Watches established" in err or "Failed" in err or "Couldn" in err:
                    ctx.signal_ready()
        except (OSError, ValueError):
            pass
        ctx.signal_ready()
    threading.Thread(target=_stderr, daemon=True).start()
    seen: set = set()
    for line in p.stdout:
        if stop.is_set():
            break
        handle_event(ctx, out, seen, line)
    if not stop.is_set():
        out.emit("WARN", f"The dropped-file watcher stopped while the game was running (exit {p.poll()}; inotify watch "
                         "limit reached or a folder removed?). Drops in AppData/Temp are NOT watched for the rest of this run.")


# ---------------------------------------------------------------- loaded modules
def descendants(root: int, proc: str = "/proc") -> list[int]:
    kids: dict[int, list[int]] = {}
    try:
        names = os.listdir(proc)
    except OSError:
        return []
    for n in names:
        if not n.isdigit():
            continue
        try:
            with open(f"{proc}/{n}/stat", "rb") as f:
                rest = f.read().rsplit(b") ", 1)[1].split()
            kids.setdefault(int(rest[1]), []).append(int(n))
        except (OSError, IndexError, ValueError):
            continue
    out, todo = [], [root]
    while todo:
        for k in kids.get(todo.pop(), []):
            out.append(k)
            todo.append(k)
    return out


def parse_maps(lines):
    """(perms, path) for every mapping that has a file name."""
    for line in lines:
        parts = line.rstrip("\n").split(None, 5)
        if len(parts) == 6 and len(parts[1]) >= 4:
            yield parts[1], parts[5]


def classify_module(ctx: Ctx, perms: str, path: str):
    """(level, kind, message) for one executable mapping, or None."""
    if "x" not in perms[:4] or not path.startswith("/"):
        return None
    deleted = path.endswith(" (deleted)")
    p = path[:-10] if deleted else path
    if deleted and os.path.splitext(p)[1].lower() in MODULE_EXT:
        return "WARN", "deleted", f"Executable module is mapped from a file that was deleted: {p}"
    in_tmp = ctx.where(p) == "temp" or (p.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
                                        and not p.startswith("/tmp/.mount_"))      # AppImage mounts are normal
    if in_tmp:
        return "WARN", "temp", f"Executable module loaded from a temporary folder: {p}"
    return None


def scan_modules(ctx: Ctx, out: Out, root: int, seen: set, state: dict) -> None:
    unreadable = 0
    pids = descendants(root)
    for pid in pids:
        try:
            with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="surrogateescape") as f:
                maps = list(parse_maps(f))
            state["readable"] = True
        except OSError:
            unreadable += 1
            continue
        try:
            with open(f"/proc/{pid}/comm", "r", errors="replace") as f:
                comm = f.read().strip()
        except OSError:
            comm = "?"
        for perms, path in maps:
            res = classify_module(ctx, perms, path)
            if res is None:
                continue
            level, kind, msg = res
            key = (comm, kind, path)
            if key in seen:
                continue
            if len(seen) < 50000:
                seen.add(key)
            out.finding("modules", level, kind, f"{msg} (process {comm}, pid {pid})")
    if pids and unreadable == len(pids) and not state.get("readable") and not state.get("warned"):
        state["warned"] = True
        out.emit("WARN", "Loaded-module checks are OFF: /proc/<pid>/maps of the sandbox's processes cannot be read "
                         "(the processes are not dumpable, or ptrace access is restricted).")


# ---------------------------------------------------------------- short-lived processes
class ProcTable:
    """pid -> parent pid, read cheaply: a pid is read once when it first shows up and forgotten when it is gone, so a
    poll costs one directory listing plus a /proc/<pid>/stat read per NEW process, not per process on the machine."""

    def __init__(self, proc: str = "/proc"):
        self.proc = proc
        self.ppid: dict[int, int] = {}

    def update(self) -> None:
        try:
            now = {int(n) for n in os.listdir(self.proc) if n.isdigit()}
        except OSError:
            return
        for pid in [p for p in self.ppid if p not in now]:
            del self.ppid[pid]
        for pid in now - self.ppid.keys():
            try:
                with open(f"{self.proc}/{pid}/stat", "rb") as f:
                    self.ppid[pid] = int(f.read().rsplit(b") ", 1)[1].split()[1])
            except (OSError, IndexError, ValueError):
                continue

    def below(self, root: int) -> list[int]:
        kids: dict[int, list[int]] = {}
        for pid, pp in self.ppid.items():
            kids.setdefault(pp, []).append(pid)
        out, todo = [], [root]
        while todo:
            for k in kids.get(todo.pop(), []):
                out.append(k)
                todo.append(k)
        return out


def read_cmdline(pid: int, proc: str = "/proc") -> tuple[str, str]:
    """(argv[0], full command line) of a process, '' when it cannot be read or has no command line."""
    try:
        with open(f"{proc}/{pid}/cmdline", "rb") as f:
            parts = f.read(4096).split(b"\0")
    except OSError:
        return "", ""
    parts = [x.decode("utf-8", "surrogateescape") for x in parts if x]
    return (parts[0], " ".join(parts)) if parts else ("", "")


def needs_judging(sigs: dict, pid: int, ppid: int, cmd: str) -> bool:
    """True when `pid` is a program that has not been judged yet. A child that has only forked still shows its
    parent's command line (the parent was judged already), so it waits until it execs something else. Records the
    command line it was handed."""
    prev = sigs.get(pid)
    if prev == cmd:
        return False
    sigs[pid] = cmd
    return not (prev is None and sigs.get(ppid) == cmd)


def judge_proc(rx, argv0: str, cmd: str, comm: str) -> bool:
    """monitor.sh's name rule: the program name taken from argv[0], from the first word (a path with a space in it
    is cut there) and from the kernel's name, each reduced to its last path component."""
    first = cmd.split(" ", 1)[0] if cmd else ""
    for n in (first, argv0, comm):
        n = re.split(r"[\\/]", n)[-1].lower()
        if n and rx.match(n):
            return True
    return False


def procs_thread(out: Out, stop: threading.Event, root: int, rx, level: str, interval: float) -> None:
    table, sigs = ProcTable(), {}
    while not stop.is_set():
        table.update()
        live = table.below(root)
        for pid in live:
            argv0, cmd = read_cmdline(pid)
            if not cmd or not needs_judging(sigs, pid, table.ppid.get(pid, 0), cmd):
                continue
            try:
                with open(f"/proc/{pid}/comm", "r", errors="replace") as f:
                    comm = f.read().strip()
            except OSError:
                comm = ""
            if judge_proc(rx, argv0, cmd, comm):
                out.finding("procs", level, "proc", f"Suspicious process caught by the fast check "
                            f"(it may be gone before the regular poll sees it): pid={pid} ppid={table.ppid.get(pid, 0)} cmd={cmd}")
        gone = set(sigs) - set(live)
        for pid in gone:
            del sigs[pid]
        stop.wait(interval)


# ---------------------------------------------------------------- registry persistence
_KEY_RE = re.compile(r"^\[(.+)\](?: \d+)?\s*$")
_VAL_RE = re.compile(r'^(?:"((?:[^"\\]|\\.)*)"|@)=(.*)$')
_V = r"software\\(?:wow6432node\\)?microsoft\\"
_NT = _V + r"windows nt\\currentversion\\"
_CV = _V + r"windows\\currentversion\\"
_SYS = r"system\\(?:currentcontrolset|controlset\d+)\\"
# (key regex on the lower-cased path, value names or None for any, level, label, only checked on a used prefix)
RULES = [
    (re.compile(rf"^{_CV}(?:run|runonce|runservices|runservicesonce|runonceex)(?:\\.*)?$"), None, "ALERT", "autorun", False),
    (re.compile(rf"^{_CV}policies\\explorer\\run$"), None, "ALERT", "autorun", False),
    (re.compile(rf"^{_NT}image file execution options\\[^\\]+$"), {"debugger", "verifierdlls"}, "ALERT", "debugger hijack", False),
    (re.compile(rf"^{_NT}silentprocessexit\\[^\\]+$"), {"monitorprocess"}, "ALERT", "silent process exit", False),
    (re.compile(rf"^{_NT}windows$"), {"appinit_dlls"}, "ALERT", "AppInit_DLLs", False),
    (re.compile(rf"^{_SYS}control\\session manager\\appcertdlls$"), None, "ALERT", "AppCertDlls", False),
    (re.compile(rf"^{_CV}explorer\\(?:shellserviceobjectdelayload|sharedtaskscheduler)$"), None, "ALERT", "shell extension autostart", False),
    (re.compile(r"^environment$"), {"userinitmprlogonscript"}, "ALERT", "logon script", False),
    # a fresh prefix writes its own defaults here during set-up, so these are only compared against a real baseline
    (re.compile(rf"^{_NT}winlogon$"), {"shell", "userinit", "taskman", "appsetup", "vmapplet", "uihost"}, "ALERT", "Winlogon", True),
    (re.compile(rf"^{_SYS}services\\[^\\]+$"), {"imagepath"}, "WARN", "service", True),
]


def _unescape(s: str) -> str:
    return s.replace('\\"', '"').replace("\\\\", "\\")


def _decode_value(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return _unescape(raw[1:-1])
    m = re.match(r"^hex\((?:1|2|7)\):([0-9a-fA-F,\s\\]*)$", raw)
    if m:                                                   # REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ as UTF-16LE bytes
        try:
            data = bytes(int(x, 16) for x in re.findall(r"[0-9a-fA-F]{2}", m.group(1)))
            return data.decode("utf-16-le", "replace").replace("\x00", " ").strip()
        except ValueError:
            pass
    return raw


def parse_hive(text: str, fresh: bool = False) -> dict:
    """{(key, value name): (key, name, value, level, label)} for the persistence-relevant values of a Wine .reg file."""
    found: dict = {}
    rules = None
    key = ""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if line.startswith("["):
            m = _KEY_RE.match(line)
            if not m:
                continue
            key = m.group(1).replace("\\\\", "\\")
            low = key.lower()
            rules = [r for r in RULES if r[0].match(low) and not (fresh and r[4])] or None
            continue
        if rules is None or not line or line[0] not in '"@':
            continue
        while line.endswith("\\") and i < len(lines):       # a long hex value continues on the next line
            line = line[:-1] + lines[i].strip()
            i += 1
        m = _VAL_RE.match(line)
        if not m:
            continue
        name = "@" if m.group(1) is None else _unescape(m.group(1))
        for rx, names, level, label, _ in rules:
            if names is None or name.lower() in names:
                found[(key.lower(), name.lower())] = (key, name, _decode_value(m.group(2)), level, label)
                break
    return found


def diff_hive(old: dict, new: dict) -> list[tuple[str, str]]:
    out = []
    for k, (key, name, value, level, label) in new.items():
        if k in old and old[k][2] == value:
            continue
        verb = "changed" if k in old else "added"
        out.append((level, f"Registry persistence {verb} ({label}): [{key}] {name} = {value[:200]}"))
    return out


def read_hive(path: str, fresh: bool):
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_HIVE:
            return None, None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return (st.st_mtime_ns, st.st_size), parse_hive(f.read(), fresh)
    except OSError:
        return None, None


class RegWatch:
    HIVES = ("user.reg", "system.reg")

    def __init__(self, prefix: str, fresh: bool):
        self.prefix, self.fresh = prefix, fresh
        self.sig: dict = {}
        self.known: dict = {}
        for h in self.HIVES:
            self.sig[h], self.known[h] = read_hive(os.path.join(prefix, h), fresh)
            self.known[h] = self.known[h] or {}

    def poll(self, out: Out) -> None:
        for h in self.HIVES:
            sig, now = read_hive(os.path.join(self.prefix, h), self.fresh)
            if sig is None or sig == self.sig[h]:
                continue
            self.sig[h] = sig
            for level, msg in diff_hive(self.known[h], now):
                out.scorer.add("reg_persist" if level == "ALERT" else "reg_service", level)
                out.emit(level, msg)
            self.known[h] = now


# ---------------------------------------------------------------- main
def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--game", default="")
    ap.add_argument("--root-pid", type=int, required=True)
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--fresh", action="store_true", help="the prefix was created by this run")
    ap.add_argument("--checks", default="drops,modules,registry,procs")
    ap.add_argument("--proc-level", choices=("warn", "alert"), default="warn")
    ap.add_argument("--proc-re", default="", help="the program-name rule of monitor.sh (SUSPICIOUS_PROCS)")
    ap.add_argument("--proc-interval", type=float, default=0.3)
    ap.add_argument("--score-file", default="")
    ap.add_argument("--ready-file", default="", help="created once the dropped-file watch is established")
    a = ap.parse_args(argv)
    checks = {c.strip() for c in a.checks.split(",") if c.strip()}
    ctx, out, stop = Ctx(a.prefix, a.game or None), Out(scorer=Scorer(a.score_file or None)), threading.Event()
    ctx.ready_file = a.ready_file
    holder: dict = {}
    rx = None
    if "procs" in checks:
        try:
            rx = re.compile(a.proc_re, re.I) if a.proc_re else None
        except re.error as e:
            out.emit("WARN", f"livewatch: the process-name rule does not compile ({e}); the fast process check is OFF")
            checks.discard("procs")
        if rx is None and "procs" in checks:
            out.emit("INFO", "livewatch: no process-name rule given (--proc-re); the fast process check is OFF")
            checks.discard("procs")
    on = [c for c in ("drops", "modules", "registry", "procs") if c in checks]
    out.emit("INFO", f"livewatch started (checks: {', '.join(on) or 'none'}; every {a.interval:g}s)")
    if "procs" in checks:
        threading.Thread(target=procs_thread, args=(out, stop, a.root_pid, rx, a.proc_level.upper(),
                                                    max(0.1, a.proc_interval)), daemon=True).start()
    if "drops" in checks:
        threading.Thread(target=drops_thread, args=(ctx, out, stop, holder), daemon=True).start()
    else:
        ctx.signal_ready()
    reg = RegWatch(a.prefix, a.fresh) if "registry" in checks else None
    if reg is not None and a.fresh:
        out.emit("INFO", "livewatch: fresh prefix, so only the Run/IFEO/AppInit-type registry keys are compared")
    mod_seen: set = set()
    mod_state: dict = {}
    try:
        while alive(a.root_pid):
            if reg is not None:
                reg.poll(out)
            if "modules" in checks:
                scan_modules(ctx, out, a.root_pid, mod_seen, mod_state)
            time.sleep(max(0.5, a.interval))
        if reg is not None:
            time.sleep(1.0)                                 # wineserver writes the hives as the game exits
            reg.poll(out)
    finally:
        stop.set()
        p = holder.get("p")
        if p is not None:
            try:
                p.terminate()
            except OSError:
                pass
        for group, n in out.suppressed.items():
            out.emit("INFO", f"livewatch: {n} more {group} warning(s) not listed (the first {WARN_CAP} were)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

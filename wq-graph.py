#!/usr/bin/env python3
"""wq-graph.py <GAMEDIR> [ALERTLOG] [--out FILE] [--watch] [--follow]

Turn one run's logs into a self-contained, interactive run report (one HTML file, no network, no libraries) in the
style of an online sandbox report: verdict, findings grouped by what they mean, processes, files, scanner matches,
registry changes, network, timeline, heuristic ATT&CK tags, and a graph of what spawned or dropped what.

Reads only files the launcher and monitor already write (nothing here changes a log):
  logs/alerts-YYYYMMDD-HHMMSS.log   "[time] [LEVEL] message" lines (monitor, livewatch, ClamAV, YARA, pre-launch)
  logs/launch-YYYYMMDD-HHMMSS.log   sandbox verifier output ([LEAK] lines)
  logs/homediff-*.log               files created/modified in a native game's private home
  logs/regdiff-*.log                registry keys and values the run added or removed
  logs/net-attempts.jsonl           connection attempts written by wq-ui while it is open

Process lines carry "ppid=N" (monitor.sh, wq-livewatch.py), so the real process tree is drawn. Lines without a parent
hang off the centre. A process that started many children shows a "x N" badge. The sandbox's own processes and Wine's
background services are marked "runtime" so the page can fold them away (never one that was flagged, and never one
started by the game).

--watch keeps logs/graph-latest.html pointing at the newest run and rewrites it every few seconds while a run is live;
the open page reloads itself, so one browser window follows run after run.

Exit status is always 0 when a page was written; it never raises into the launcher.
"""
from __future__ import annotations

import html
import json
import os
import re
import signal
import sys
import time
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\] \[(INFO|WARN|ALERT)\] ?(.*)$")
PID = re.compile(r"\bpid=(\d+)")
PPID = re.compile(r"\bppid=(\d+)")
CMD = re.compile(r"\bcmd=(.*)$")
EVENT_TAIL = re.compile(r"^(?P<head>.*?): (?P<path>(?:/|~/)\S.*?) \((?P<ev>[A-Z_,]+)\)$")
LEVEL = {"INFO": 0, "WARN": 1, "ALERT": 2}
INTERP = {"bash", "sh", "dash", "zsh", "python", "python3", "perl", "ruby", "node", "wine", "wine64", "wine-preloader",
          "wine64-preloader", "proton", "umu-run", "env", "java", "mono", "cmd.exe", "cmd"}
SHELLS = {"bash", "sh", "dash", "zsh"}
MERGE_OVER = 8          # same-named quiet processes beyond this many collapse into one node
FILES_PER_DIR = 10      # quiet files of one folder beyond this many collapse into one node
CAP = {"proc": 400, "file": 600, "mod": 150, "reg": 150, "net": 150, "scan": 150}
NOTE_CAP = 40           # notes kept per node
ITEM_CAP = 300          # lines kept per finding group (alerts are always kept)
REG_ROWS = 600          # registry changes kept per hive
# scanner lines that describe the scan, not a finding: kept as notes on the Scans group instead of nodes of their own
STATUS_RE = re.compile(r"database is|signatures are|scanned:|\.\.\. and \d+ more|ruleset|could not update|scan skipped|"
                       r"cannot run|did not complete|nothing new to scan|switched on but")
LEAK_RE = re.compile(r"\[LEAK\]|SANDBOX LEAK")


def clean(s: str) -> str:
    return "".join(c for c in ANSI.sub("", s) if c == "\t" or c >= " ")


def read(path: Path | None, limit: int = 4 * 1024 * 1024) -> str:
    """A log as text. A file bigger than `limit` keeps its first quarter and its last three quarters (cut at line
    ends): the end of an alert log holds the last alerts and the "Game process ended" line the verdict needs."""
    if path is None:
        return ""
    try:
        with path.open("rb") as f:
            size = f.seek(0, os.SEEK_END)
            f.seek(0)
            if size <= limit:
                return f.read(limit).decode("utf-8", "replace")
            head = f.read(limit // 4)
            f.seek(size - (limit - limit // 4))
            tail = f.read()
    except OSError:
        return ""
    head = head[:head.rfind(b"\n") + 1]
    tail = tail[tail.find(b"\n") + 1:]
    return (head + tail).decode("utf-8", "replace")


def base(p: str) -> str:
    return re.split(r"[\\/]", p.rstrip("/\\"))[-1] or p


class Graph:
    def __init__(self, name: str):
        self.nodes: dict[str, dict] = {}
        self.edges: list[list] = []
        self._ek: set[tuple[str, str]] = set()
        self.t0: float | None = None
        self.name = name
        self.add("root", "root", name, 0, 0.0)

    # -- building
    def add(self, nid: str, typ: str, label: str, sev: int = 0, t: float = 0.0, **kw) -> dict:
        n = self.nodes.get(nid)
        if n is None:
            n = {"id": nid, "type": typ, "label": label, "sev": sev, "t": round(t, 1), "new": False, "count": 1,
                 "notes": [], "badges": []}
            n.update(kw)
            self.nodes[nid] = n
        else:
            n["sev"] = max(n["sev"], sev)
            n["t"] = min(n["t"], round(t, 1))
        return n

    def note(self, n: dict, level: str, t: float, text: str) -> None:
        if len(n["notes"]) < NOTE_CAP:
            n["notes"].append([level, round(t, 1), text[:700]])
        n["sev"] = max(n["sev"], LEVEL.get(level, 0))

    def link(self, a: str, b: str, kind: str = "") -> None:
        if a != b and a in self.nodes and b in self.nodes and (a, b) not in self._ek:
            self._ek.add((a, b))
            self.edges.append([a, b, kind])

    def hub(self, key: str, label: str) -> str:
        hid = "hub:" + key
        if hid not in self.nodes:
            self.add(hid, "hub", label, 0, 0.0)
            self.link("root", hid, "hub")
        return hid


# the Windows Startup folder, not any game folder that happens to be called Startup
STARTUP_DIR = re.compile(r"/start menu/programs/startup(/|$)|/users/[^/]+/startup(/|$)")


def where_label(path: str, game: str) -> str:
    low = path.lower()
    if STARTUP_DIR.search(low):
        return "Startup"
    if "/windows/system32/tasks" in low or "/windows/tasks" in low:
        return "Scheduled tasks"
    if "/system32" in low or "/syswow64" in low:
        return "system32"
    if "/temp/" in low or low.endswith("/temp") or low.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or "/tmp/" in low:
        return "Temp"
    if "/appdata" in low or ("/users/" in low and "/drive_c/" in low):
        return "AppData / users"
    if "/programdata" in low:
        return "ProgramData"
    if "/drive_c/windows" in low:
        return "windows"
    if path.startswith("~/") or "/home/" in low and "_sandbox" in low:
        return "private home"
    if game and path.startswith(game):
        return "game folder"
    return "other"


def file_kind(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in (".exe", ".dll", ".sys", ".scr", ".com", ".so", ".ocx", ".cpl", ".msi", ".appimage"):
        return "exec"
    if ext in (".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".sh", ".py", ".lnk", ".hta"):
        return "script"
    if ext in (".tmp", ".dat", ".bin", ".bak"):
        return "blob"
    return "file"


def proc_label(cmd: str, pid: str) -> str:
    if not cmd.split():
        return f"pid {pid}"
    program, args = split_cmd(cmd)
    exe = base(program)
    if exe.lower() in SHELLS and re.search(r"(^|\s)-[A-Za-z]*c(\s|$)", args):
        return f"{exe} -c"[:46]                      # an inline script: its first word is often just a comment
    words, arg, skip = args.split(), "", False
    for a in words:
        if skip:
            skip = False
        elif a in ("--rcfile", "--init-file", "-o", "-O"):
            skip = True
        elif not a.startswith("-") and not re.fullmatch(r"/[A-Za-z?]", a):
            arg = a
            break
    if exe.lower() in INTERP and arg:
        return f"{exe} {base(arg)}"[:46]
    return exe[:46]


# Lines that only describe other lines (a scanner's totals, "and N more", the kill switch firing). summarize-run.sh does
# not count such ALERTs as findings either.
META_RE = re.compile(r"Kill switch triggered|No terminal emulator found|ClamAV flagged \d+ of|ClamAV: \.\.\. and \d+ more|"
                     r"YARA: \.\.\. and \d+ more|YARA: \d+ file\(s\) scanned: ")
# the same lines of the launch log that summarize-run.sh lists as launch warnings
LAUNCH_WARN_RE = re.compile(r"^(Warning: |wq: |\[SANDBOX-VERIFY\] DEGRADED)")
LAUNCH_SKIP_RE = re.compile(r"^wq: (native launch|one-time run|game exited|running |pre-launch scan|note: still in group|"
                            r"\(WQ_EXTRACT_SANDBOX|aborting launch|SANDBOX LEAK|refusing to launch|firejail refused|"
                            r"hardened helper|using the previous|   )")
YARA_HIT = re.compile(r"^YARA: (high-risk rule )?(?!\.\.\.)([A-Za-z0-9_]+)(?: \((.*)\))? matched (.+)$")

# Findings, most important first: (id, pattern, title, why it matters). The first pattern that matches a WARN or ALERT
# line files it; the last entry catches the rest. The text explains the check, it does not judge this game.
CATEGORIES = [
    ("leak", r"SANDBOX LEAK|\[LEAK\]", "Sandbox leak", "Something that should be hidden was reachable from inside the jail."),
    ("bait", r"^Bait ", "Decoy files touched",
     "Fake credential files (browser logins, wallets, SSH keys, ...) that no game has a reason to open. Something looked at or changed them."),
    ("launch", r"^(Warning: |wq: |\[SANDBOX-VERIFY\] DEGRADED)", "Launch warnings",
     "Printed while the jail was being set up. A protection the profile asked for may not be in effect."),
    ("net", r"^\d+ attempt\(s\) to ", "Network connections", "Addresses the sandbox tried to reach."),
    ("blocked", r"Launch refused|launch was refused|Pre-launch risk score", "Launch refused",
     "The pre-launch scan did not let this run start."),
    ("persist", r"Registry persistence|Persistence key|persistence entries|Startup folder|into Startup|[Ss]cheduled task|Security-relevant key|"
                r"hive .*(modified|symlink)|reg\.exe modifying|autostart",
     "Persistence", "Changes that can make code start again by itself, or that tamper with protected registry keys."),
    ("av", r"^ClamAV: (?!.*(skipped|database|password|cannot|did not|nothing new))", "Antivirus detections",
     "ClamAV matched a known signature."),
    ("yhigh", r"^YARA: high-risk rule", "High-risk YARA matches",
     "Rules written to identify malware matched. They can also fire on clean files, so check which file and which rule."),
    ("proc", r"Suspicious process|spawned child|cmd\.exe with|rundll32 with|fork storm|child processes|new processes in|"
             r"unusual-process|could be inspected|^Script ", "Suspicious processes",
     "Programs or command lines that games seldom need. Installers often use some of them (regsvr32, msiexec)."),
    ("module", r"Executable module", "Code loaded from unusual places",
     "A library was loaded from a temporary folder, or its file was deleted while it was in use."),
    ("drop", r"Executable written|Script written|file written|saved as|file dropped|dropped into|New executable|"
             r"New file in windows|system32|\((?:CREATE|MOVED_TO|CLOSE_WRITE|MODIFY|ATTRIB|DELETE)[A-Z_,]*\)$",
     "Files written during the run",
     "New programs, scripts or system files. Installers do this by design: check that the names and places make sense."),
    ("ymed", r"^YARA: (?!\.\.\.|.*(skipped|cannot|did not|timed out|reported errors))[A-Za-z0-9_]+.* matched ",
     "Suspicious YARA matches", "Broad pattern rules. Common in ordinary software; weigh them together with the rest."),
    ("static", r"^(Pre-launch|capa|DIE|YARA|ClamAV|Last run scored)", "Scanner notes",
     "Static checks, and scans that were limited or could not run."),
    ("coverage", r"OFF|NOT watched|not watched|NOT hidden|NOT checked|stopped while|coverage|disabled|cannot be read|"
                 r"could not|not found|unavailable|without a sandbox", "Gaps in protection or monitoring",
     "Things this run did not block or could not see."),
    ("other", r"", "Other notes", ""),
]
CATEGORY_RE = [(i, re.compile(p), t, w) for i, p, t, w in CATEGORIES]
# A scanner line names a file, and that name can contain any word ("Startup", "system32", "scheduled task"): such a line
# is only ever filed under the scanner groups, never under persistence or dropped files.
SCANNER_LINE = re.compile(r"^(YARA|ClamAV|capa|DIE|Pre-launch)\b")
SCANNER_CATS = {"av", "yhigh", "ymed", "static", "coverage", "other", "blocked"}

# the sandbox's own processes and Wine's background services
HOST_RUNTIME = {"firejail", "xephyr", "xvfb", "xauth", "umu-run", "srt-bwrap", "bwrap", "pv-adverb", "proton",
                "wineserver", "wine-preloader", "wine64-preloader", "pressure-vessel-wrap", "reaper"}
WIN_RUNTIME = {"services.exe", "winedevice.exe", "plugplay.exe", "svchost.exe", "lsass.exe", "rpcss.exe",
               "explorer.exe", "tabtip.exe", "conhost.exe", "umu.exe", "winemenubuilder.exe", "wineboot.exe",
               "start.exe"}
WIN_EXE = re.compile(r'^"?([A-Za-z]:[\\/].*?\.(?:exe|com|bat|cmd|scr|msi))(?="|\s|$)', re.I)


def split_cmd(cmd: str) -> tuple[str, str]:
    """(program, arguments). The monitor joins argv with spaces, so a Windows path such as C:\\Program Files\\x.exe
    has to be found by its extension."""
    m = WIN_EXE.match(cmd)
    if m:
        return m.group(1), cmd[m.end():].strip('" ')
    exe, _, args = cmd.partition(" ")
    return exe, args.strip()


def runtime_name(cmd: str) -> bool:
    exe, args = split_cmd(cmd)
    low = exe.lower().replace("/", "\\")
    if low.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\explorer.exe")):
        return base(low) in WIN_RUNTIME
    if re.match(r"^[a-z]:", low):
        return False
    name = base(exe).lower()
    if re.fullmatch(r"python[0-9.]*", name):
        name = base(next((a for a in args.split() if not a.startswith("-")), "")).lower()
    return name in HOST_RUNTIME


def parse_regdiff(text: str) -> list[dict]:
    """reg-diff.sh's log as [{hive, rows: [[+|-, key, value]]}]. Newer logs list "key changes" with the key of every
    value; older ones only have the raw diff, where a value added to an existing key has no key to show."""
    exact: dict[str, list] = {}
    raw: dict[str, list] = {}
    mode, hive, keys = "", "", {"+": "", "-": ""}
    for line in text.splitlines():
        line = clean(line)
        h = re.match(r"^(?:=== (\S+) ===|--- key changes in (\S+) ---)$", line)
        if h:
            mode, hive, keys = ("raw" if h.group(1) else "exact"), h.group(1) or h.group(2), {"+": "", "-": ""}
        elif line.startswith("--- ") and line.endswith(" ---"):
            mode = ""
        elif mode == "exact":
            f = line.split("\t")
            if len(f) >= 3 and f[0] in "+-":
                row = [f[0], f[2][:300], "\t".join(f[3:])[:300] if f[1] == "V" else ""]
                exact.setdefault(hive, []).append(row)
        elif mode == "raw":
            if re.match(r"^[0-9,]+[acd][0-9,]+$", line):
                keys = {"+": "", "-": ""}
            elif line.startswith(("> ", "< ")):
                op, body = ("+" if line[0] == ">" else "-"), line[2:]
                if body.startswith("["):
                    keys[op] = re.sub(r"\] \d+\s*$", "", body[1:])[:300]
                    raw.setdefault(hive, []).append([op, keys[op], ""])
                elif body.strip() and not body.startswith(("#", ";", " ", "\t")):
                    raw.setdefault(hive, []).append([op, keys[op], body[:300]])
    out = []
    for hive in dict.fromkeys(list(raw) + list(exact)):
        rows = exact.get(hive) or raw.get(hive) or []
        keyed = {(r[0], r[1]) for r in rows if r[2]}
        rows = [r for r in rows if r[2] or (r[0], r[1]) not in keyed]       # a key line is implied by its values
        out.append({"hive": hive, "total": len(rows), "rows": rows[:REG_ROWS]})
    return out


def run_regdiffs(logs: Path, text: str, stamp: str) -> list[dict]:
    names = set(re.findall(r"regdiff-\d{8}-\d{6}\.log", text))
    if stamp:                       # a persistence alert does not name its diff: take those written before the next run
        later = sorted(m.group(1) for p in logs.glob("alerts-*.log")
                       if (m := re.fullmatch(r"alerts-(\d{8}-\d{6})\.log", p.name)) and m.group(1) > stamp)
        for p in logs.glob("regdiff-*.log"):
            s = p.name[8:-4]
            if s >= stamp and (not later or s < later[0]):
                names.add(p.name)
    return parse_regdiff("\n".join(read(logs / n) for n in sorted(names)))


def scan_summaries(events) -> list[dict]:
    """The scanners' own totals, so the page can say how much was scanned and how much of it is listed."""
    out: dict[str, dict] = {}
    listed = {"high": 0, "med": 0}
    for _t, level, msg in events:
        m = YARA_HIT.match(msg)
        if m and level != "INFO":
            listed["high" if m.group(1) else "med"] += 1
        y = re.match(r"^YARA: (\d+) file\(s\) scanned: (\d+) high-risk, (\d+) suspicious, (\d+) informational", msg)
        if y:
            out["YARA"] = {"tool": "YARA", "files": int(y.group(1)), "high": int(y.group(2)), "med": int(y.group(3)),
                           "info": int(y.group(4)), "level": level}
        n = re.match(r"^YARA: (\d+) file\(s\) scanned, no matches", msg)
        if n:
            out.setdefault("YARA", {"tool": "YARA", "files": int(n.group(1)), "high": 0, "med": 0, "info": 0, "level": level})
        c = re.match(r"^ClamAV: (\d+) file\(s\) scanned, none flagged", msg)
        if c:
            out.setdefault("ClamAV", {"tool": "ClamAV", "files": int(c.group(1)), "found": 0, "level": level})
        f = re.match(r"^ClamAV flagged (\d+) of (\d+) scanned", msg)
        if f:
            out["ClamAV"] = {"tool": "ClamAV", "files": int(f.group(2)), "found": int(f.group(1)), "level": level}
        lg = re.search(r"((?:yara|clamscan)-[\w.-]+\.log)", msg)
        if lg:
            tool = "YARA" if lg.group(1).startswith("yara") else "ClamAV"
            if tool in out:
                out[tool]["log"] = lg.group(1)
    if "YARA" in out:
        out["YARA"].update(listedHigh=listed["high"], listedMed=listed["med"])
    return list(out.values())


def finding_key(msg: str) -> str:
    """A flagged line with what changes from run to run (pids, ports, hashes, temp names) removed, so the same finding in
    two runs compares equal."""
    msg = re.sub(r"  \(and \d+ similar\)$", "", msg)
    msg = re.sub(r"\b(pid|ppid)=\d+", r"\1=#", msg)
    msg = re.sub(r"\(firejail pid \d+|\bpid \d+", "pid #", msg)
    msg = re.sub(r"[0-9a-fA-F]{12,}|\.[A-Za-z0-9]{6,}(?=[/\s]|$)|:\d{4,5}\b", "#", msg)
    return msg[:300]


def previous_keys(alertlog: Path) -> tuple[str, set[str]] | None:
    """(stamp, flagged-line keys) of the run before this one, or None when there is none."""
    m = re.fullmatch(r"alerts-(\d{8}-\d{6})\.log", alertlog.name)
    if not m:
        return None
    before = [p for p in alertlog.parent.glob("alerts-*.log")
              if RUN_LOG.fullmatch(p.name) and p.name < alertlog.name]
    if not before:
        return None
    prev = max(before, key=lambda p: p.name)
    keys = set()
    for raw in read(prev).splitlines():
        mm = LINE.match(clean(raw))
        if mm and mm.group(2) != "INFO" and not META_RE.search(mm.group(3)):
            keys.add(finding_key(mm.group(3)))
    for raw in read(prev.with_name(prev.name.replace("alerts-", "launch-"))).splitlines():      # warnings and leaks live here
        line = clean(raw).strip()
        if LEAK_RE.search(line) or (LAUNCH_WARN_RE.search(line) and not LAUNCH_SKIP_RE.search(line)):
            keys.add(finding_key(line[:500]))
    return prev.name[7:-4], keys


def group_findings(rows: list[tuple], known: set[str] | None = None) -> list[dict]:
    """rows: (t, level, message, node id). One group per category, alerts first."""
    groups: dict[str, dict] = {}
    for t, level, msg, ref in rows:
        scanner = bool(SCANNER_LINE.match(msg))
        for order, (cid, rx, title, why) in enumerate(CATEGORY_RE):
            if (not scanner or cid in SCANNER_CATS) and rx.search(msg):
                break
        g = groups.setdefault(cid, {"id": cid, "title": title, "why": why, "sev": 0, "order": order, "items": [], "total": 0})
        g["sev"] = max(g["sev"], LEVEL.get(level, 0))
        g["total"] += 1
        if len(g["items"]) < ITEM_CAP or level == "ALERT":
            g["items"].append([round(t, 1), level, ref, msg[:700]] + ([finding_key(msg) not in known] if known is not None else []))
    return sorted(groups.values(), key=lambda g: (-g["sev"], g["order"]))


# Heuristic ATT&CK tags: a hint for the reader, not a verdict. (pattern, technique id, name, tactic)
MITRE = [
    (r"Registry persistence|Persistence key written|reg\.exe modifying persistence|Startup folder|dropped into Startup",
     "T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    (r"scheduled task|/windows/system32/tasks", "T1053", "Scheduled Task/Job", "Persistence"),
    (r"cmd\.exe with redirection", "T1059.003", "Windows Command Shell", "Execution"),
    (r"Script .* run by|Script written", "T1059", "Command and Scripting Interpreter", "Execution"),
    (r"rundll32 with", "T1218.011", "Rundll32", "Defense Evasion"),
    (r"module loaded from a temporary folder", "T1129", "Shared Modules", "Execution"),
    (r"file that was deleted", "T1070.004", "File Deletion", "Defense Evasion"),
    (r"credential stores", "T1552.001", "Credentials In Files", "Credential Access"),
    (r"Registry hive modified|Security-relevant key removed", "T1112", "Modify Registry", "Defense Evasion"),
    (r"fork storm|child processes so far", "T1106", "Native API (process spawning)", "Execution"),
    (r"Executable written to|Suspicious file dropped|New executable in game dir", "T1105", "Ingress Tool Transfer (dropped payload)", "Command and Control"),
]
MITRE_RE = [(re.compile(p, re.I), i, n, t) for p, i, n, t in MITRE]
KIND_RE = [("module", re.compile(r"Executable module")), ("registry", re.compile(r"Registry|Persistence key|key removed|hive")),
           ("scan", re.compile(r"^(YARA|ClamAV|capa|Pre-launch|DIE|Launch refused)")),
           ("file", re.compile(r"\((?:[A-Z_]+,?)+\)$|Home diff|dropped|written")), ("process", re.compile(r"pid=|[Pp]rocess|Script "))]


def classify(msg: str) -> str:
    return next((k for k, rx in KIND_RE if rx.search(msg)), "monitor")


def read_taint(gamedir: Path) -> dict | None:
    rows = read(gamedir / "logs" / ".tainted", 4096).splitlines()
    return {"date": rows[1] if len(rows) > 1 else "", "why": rows[2] if len(rows) > 2 else ""} if rows else None


def build(gamedir: Path, alertlog: Path) -> dict:
    text = read(alertlog)
    stamp_m = re.search(r"alerts-(\d{8}-\d{6})", alertlog.name)
    stamp = stamp_m.group(1) if stamp_m else ""
    launch = alertlog.with_name(alertlog.name.replace("alerts-", "launch-")) if stamp else None
    game_path = ""
    m = re.search(r"Monitor started for (\S+)", text)
    if m:
        game_path = m.group(1)
    g = Graph(gamedir.name)
    root = g.nodes["root"]
    events: list[tuple[float, str, str]] = []
    for raw in text.splitlines():
        mm = LINE.match(clean(raw))
        if not mm:
            continue
        try:
            ts = time.mktime(time.strptime(mm.group(1), "%Y-%m-%d %H:%M:%S"))
        except (ValueError, OverflowError):
            continue
        if g.t0 is None:
            g.t0 = ts
        events.append((ts - g.t0, mm.group(2), mm.group(3)))
    t_end = events[-1][0] if events else 0.0

    pids: dict[str, str] = {}                  # pid -> node id
    parents: dict[str, str] = {}               # pid -> parent pid, linked once every line has been read
    counts = {k: 0 for k in CAP}
    spawn_re = re.compile(r"Process pid=(\d+) has started (\d+) child processes")

    def proc_node(pid: str, cmd: str, t: float) -> dict | None:
        nid = pids.get(pid)
        if nid:
            n = g.nodes[nid]
            if cmd and not n.get("cmd"):
                n["cmd"], n["label"] = cmd[:600], proc_label(cmd, pid)
            return n
        if counts["proc"] >= CAP["proc"]:
            return None
        counts["proc"] += 1
        nid = "p:" + pid
        n = g.add(nid, "proc", proc_label(cmd, pid), 0, t, pid=pid, cmd=cmd[:600])
        pids[pid] = nid
        return n

    def absolute(p: str) -> str:
        """Scanner lines give paths relative to the game folder (game/Game.exe)."""
        return p if p.startswith(("/", "~")) else (game_path or str(gamedir)).rstrip("/") + "/" + p

    def file_node(path: str, t: float, level: str, ev: str = "") -> dict | None:
        nid = "f:" + path
        if nid in g.nodes:
            if "CREATE" in ev or "MOVED_TO" in ev:
                g.nodes[nid]["new"] = True
            return g.nodes[nid]
        if counts["file"] >= CAP["file"]:
            return None
        counts["file"] += 1
        n = g.add(nid, "file", base(path) or path, 0, t, path=path, fkind=file_kind(path))
        if "CREATE" in ev or "MOVED_TO" in ev:
            n["new"] = True
        g.link(g.hub(where_label(path, game_path), where_label(path, game_path)), nid, "drop")
        return n

    def generic_pid_line(level: str, t: float, msg: str) -> bool:
        pm = PID.search(msg)
        if not pm:
            return False
        cm = CMD.search(msg)
        cmd = cm.group(1).strip() if cm else ""
        pid = pm.group(1)
        if msg.startswith(("Executable module", "Executable written")):
            return False
        pp = PPID.search(msg.split("cmd=", 1)[0])           # only before cmd=: a command line can contain anything
        if pp:
            parents.setdefault(pid, pp.group(1))
        sp = spawn_re.search(msg)
        if sp:
            n = proc_node(sp.group(1), cmd, t)
            if n:
                n["count"] = max(n["count"], int(sp.group(2)))
                g.note(n, level, t, msg)
            return True
        n = proc_node(pid, cmd, t)
        if n is None:
            return True
        g.note(n, level, t, msg)
        return True

    for t, level, msg in events:
        # -- processes
        if msg.startswith("New process") or msg.startswith("Process now runs"):
            pm, cm = PID.search(msg), CMD.search(msg)
            if pm:
                n = proc_node(pm.group(1), cm.group(1).strip() if cm else "", t)
                pp = PPID.search(msg.split("cmd=", 1)[0])
                if n and pp:
                    parents[pm.group(1)] = pp.group(1)
            continue

        # -- scanner findings
        sm = YARA_HIT.match(msg)
        if sm and level != "INFO":
            fpath = sm.group(4)
            fn = file_node(absolute(fpath), t, level)
            if fn:
                fn["badges"].append("YARA")
                g.note(fn, level, t, msg)
                detail = sm.group(3) or ""
                sc = re.match(r"^score (\d+)(?:: )?(.*)$", detail)
                fn.setdefault("rules", []).append({"tool": "YARA", "rule": sm.group(2), "sev": LEVEL[level],
                                                   "high": bool(sm.group(1)), "score": int(sc.group(1)) if sc else None,
                                                   "desc": (sc.group(2) if sc else detail)[:200]})
            continue
        cm2 = re.match(r"^ClamAV: (.+?): ([^:]+)$", msg) or re.match(r"^ClamAV: (.+?) is password-protected", msg)
        if cm2 and level != "INFO":
            fpath = cm2.group(1)
            fn = file_node(absolute(fpath), t, level)
            if fn:
                fn["badges"].append("ClamAV")
                g.note(fn, level, t, msg)
                fn.setdefault("rules", []).append({"tool": "ClamAV", "sev": LEVEL[level], "high": level == "ALERT",
                                                   "rule": cm2.group(2)[:120] if cm2.lastindex == 2 else "password-protected",
                                                   "score": None, "desc": ""})
            continue
        if msg.startswith(("Pre-launch", "ClamAV", "YARA", "capa")):
            if META_RE.search(msg):
                continue                                        # totals and "and N more": see scan_summaries()
            if STATUS_RE.search(msg):
                sh = g.nodes[g.hub("scans", "Scans")]           # notes only: a status line is not a finding
                if len(sh["notes"]) < NOTE_CAP:
                    sh["notes"].append([level, round(t, 1), msg[:700]])
            elif level != "INFO" and counts["scan"] < CAP["scan"]:
                counts["scan"] += 1
                nid = f"s:{counts['scan']}"
                n = g.add(nid, "scan", re.sub(r"^(Pre-launch:? ?)", "", msg)[:46], LEVEL[level], t)
                g.note(n, level, t, msg)
                g.link(g.hub("scans", "Scans"), nid, "scan")
            continue

        # -- registry
        if msg.startswith(("Registry persistence", "Persistence key written", "Security-relevant key removed")) or ("Registry" in msg and "pid=" not in msg):
            if counts["reg"] < CAP["reg"]:
                counts["reg"] += 1
                rm = re.match(r"^Registry persistence (\w+) \((.*?)\): \[(.*?)\] (.*?) = (.*)$", msg)
                rd = re.match(r"^Registry changed in (\S+) \(\+(\d+) / -(\d+)\)", msg)
                label = (f"{rm.group(2)}: {rm.group(4)}" if rm else f"{rd.group(1)}  +{rd.group(2)} / -{rd.group(3)}" if rd else msg)[:46]
                nid = f"r:{counts['reg']}"
                n = g.add(nid, "reg", label, LEVEL[level], t, key=(rm.group(3) if rm else rd.group(1) if rd else ""))
                g.note(n, level, t, msg)
                g.link(g.hub("reg", "Registry"), nid, "reg")
            continue

        # -- loaded modules (process named in the line)
        mod = re.match(r"^(Executable module (?:loaded from a temporary folder|is mapped from a file that was deleted)): "
                       r"(.+?) \(process (.+?), pid (\d+)\)$", msg)
        if mod:
            if counts["mod"] < CAP["mod"]:
                counts["mod"] += 1
                path, comm, pid = mod.group(2), mod.group(3), mod.group(4)
                mn = g.add("m:" + path, "mod", base(path), LEVEL[level], t, path=path)
                g.note(mn, level, t, msg)
                pn = proc_node(pid, comm, t)
                g.link(pn["id"] if pn else "root", mn["id"], "load")
            continue

        # -- process alerts and warnings that name a pid
        if generic_pid_line(level, t, msg):
            continue

        # -- files: "<what>: <path> (EVENT)"
        em = EVENT_TAIL.match(msg)
        if em:
            path, ev = em.group("path"), em.group("ev")
            fn = file_node(path, t, level, ev)
            if fn:
                g.note(fn, level, t, msg)
            continue

        # -- the rest (Home diff, monitor chatter) is not drawn
    # -- parents, then which processes are only the sandbox's own plumbing
    for pid, ppid in parents.items():
        if pid in pids and ppid in pids:
            g.link(pids[ppid], pids[pid], "spawn")
    jail = re.search(r"\(firejail pid (\d+)", text)
    loaded = {a for a, _b, k in g.edges if k == "load"}
    def is_runtime(pid: str, seen: set) -> bool:
        nid = pids[pid]
        n = g.nodes[nid]
        if n["sev"] or n["badges"] or nid in loaded or not runtime_name(n.get("cmd", "")):
            return False
        up = parents.get(pid)           # started by the launcher or by other runtime; an unknown parent does not count
        if jail and up == jail.group(1):
            return True
        return up in pids and up not in seen and is_runtime(up, seen | {pid})
    for pid, nid in pids.items():
        if is_runtime(pid, set()):
            g.nodes[nid]["runtime"] = True

    # -- processes started by the sandbox's own preflight check (it runs su, ssh and the like on purpose to prove they are
    # blocked). They stay flagged, because only the timing tells them from a game doing the same; the page marks them.
    def in_preflight(pid: str) -> bool:
        for _ in range(12):
            pid = parents.get(pid, "")
            n = g.nodes.get(pids.get(pid, ""))
            if n and re.match(r"^(ba|da|z)?sh -c # preflight\b", n.get("cmd", "")):
                return True
            if not n:
                return False
        return False
    for pid, nid in pids.items():
        if in_preflight(pid):
            g.nodes[nid]["preflight"] = True

    # -- homediff log
    hd = gamedir / "logs"
    homelog = None
    for mt in re.finditer(r"homediff-\d{8}-\d{6}\.log", text):
        homelog = hd / mt.group(0)
    for raw in read(homelog).splitlines()[:300]:
        hm = re.match(r"^\s+(created|modified|removed)\s+(\S.*)$", clean(raw))
        if hm and counts["file"] < CAP["file"]:
            fn = file_node(hm.group(2), t_end, "INFO", "CREATE" if hm.group(1) == "created" else "")
            if fn:
                g.note(fn, "INFO", t_end, f"home diff: {hm.group(1)}")

    # -- sandbox leaks reported from inside the jail
    for raw in read(launch).splitlines():
        line = clean(raw).strip()
        if LEAK_RE.search(line) and counts["scan"] < CAP["scan"]:
            counts["scan"] += 1
            n = g.add(f"leak:{counts['scan']}", "leak", re.sub(r"^.*?(LEAK\]?:?)\s*", "", line)[:46] or "sandbox leak",
                      2, t_end)
            g.note(n, "ALERT", t_end, line)
            g.link(g.hub("scans", "Scans"), n["id"], "scan")

    # -- network attempts inside this run's window
    if g.t0 is not None:
        lo, hi = g.t0 - 1, g.t0 + t_end + 5
        dest: dict[str, dict] = {}
        for raw in read(gamedir / "logs" / "net-attempts.jsonl", 1024 * 1024).splitlines():
            try:
                r = json.loads(raw)
                tt = float(r["t"])
                if not lo <= tt <= hi:
                    continue
                key = f"{r['a']}:{int(r['p'])}"
            except (ValueError, KeyError, TypeError):
                continue
            d = dest.setdefault(key, {"n": 0, "blocked": 0, "t": tt - g.t0, "proto": r.get("pr", "")})
            d["n"] += 1
            d["blocked"] += 1 if r.get("b") else 0
        for key, d in list(dest.items())[: CAP["net"]]:
            let_through = d["n"] - d["blocked"]
            n = g.add("n:" + key, "net", key, 2 if let_through else 1, max(d["t"], 0.0))
            n["count"] = d["n"]
            g.note(n, "ALERT" if let_through else "WARN", d["t"],
                   f"{d['n']} attempt(s) to {key}: {d['blocked']} blocked, {let_through} let through"
                   + (f" ({d['proto']})" if d["proto"] else ""))
            g.link(g.hub("net", "Network"), n["id"], "net")

    # -- attach loose processes to the centre; collapse noise
    has_parent = {e[1] for e in g.edges}
    for nid, n in g.nodes.items():
        if n["type"] == "proc" and nid not in has_parent:
            g.link("root", nid, "spawn")
    collapse(g)

    for n in g.nodes.values():
        n["badges"] = sorted(set(n["badges"]))
        if n["type"] == "proc" and n["count"] > 1 and not n.get("merged"):
            n["fan"] = n["count"]
    root["sev"] = max((n["sev"] for n in g.nodes.values()), default=0)
    stats = {k: sum(1 for n in g.nodes.values() if n["type"] == k) for k in ("proc", "file", "mod", "reg", "net", "scan", "leak")}
    stats["scan"] += sum(1 for n in g.nodes.values() if n.get("rules"))
    stats["runtime"] = sum(1 for n in g.nodes.values() if n.get("runtime"))
    alerts = sum(1 for _, lv, m in events if lv == "ALERT" and not META_RE.search(m))
    if not alerts and any(lv == "ALERT" for _, lv, _m in events):
        alerts = 1                                      # only summary lines: still one thing to look at
    warns = sum(1 for _, lv, _m in events if lv == "WARN")

    # -- chronological event list (what the Timeline and the Behavior list show), each tied to a node when one can be found
    tl, mitre = [], {}
    by_note = {(x[1], x[2][:500]): n["id"] for n in g.nodes.values() for x in n["notes"]}   # the node a log line was filed under
    flagged = []
    for i, (t, level, msg) in enumerate(events):
        if i >= 3000 and level == "INFO":
            continue
        ref = by_note.get((round(t, 1), msg[:500]), "") or by_note.get((round(t, 1), msg[:700]), "")
        pm = PID.search(msg)
        if not ref and pm and ("p:" + pm.group(1)) in g.nodes:
            ref = "p:" + pm.group(1)
        tl.append([round(t, 1), level, classify(msg), ref, msg[:500]])
        if level != "INFO" and not META_RE.search(msg):
            flagged.append((t, level, msg, ref))
        if level != "INFO":
            for rx, tid, name, tactic in MITRE_RE:
                if rx.search(msg):
                    m = mitre.setdefault(tid, {"id": tid, "name": name, "tactic": tactic, "n": 0, "refs": []})
                    m["n"] += 1
                    if ref and ref not in m["refs"] and len(m["refs"]) < 12:
                        m["refs"].append(ref)
    if stats["net"]:
        mitre.setdefault("T1071", {"id": "T1071", "name": "Application Layer Protocol (outbound attempts)", "tactic": "Command and Control",
                                   "n": stats["net"], "refs": [n["id"] for n in g.nodes.values() if n["type"] == "net"][:12]})

    taint = read_taint(gamedir)
    launch_text = read(launch)
    launch_warns, leaks = [], []
    for raw in launch_text.splitlines():
        line = clean(raw).strip()
        if LEAK_RE.search(line):
            leaks.append(line)
        elif LAUNCH_WARN_RE.search(line) and not LAUNCH_SKIP_RE.search(line):
            launch_warns.append(line[:500])
    launch_warns = list(dict.fromkeys(launch_warns))          # the same line printed twice is one warning
    seen_w: dict[str, int] = {}
    for w in launch_warns:
        k = re.sub(r"[0-9a-f]{32,}", "<id>", w)
        seen_w[k] = seen_w.get(k, 0) + 1
    first = {}
    for w in launch_warns:
        first.setdefault(re.sub(r"[0-9a-f]{32,}", "<id>", w), w)
    launch_warns = [first[k] + (f"  (and {n - 1} similar)" if n > 1 else "") for k, n in seen_w.items()][:100]
    leaks = list(dict.fromkeys(leaks))[:50]
    leak_refs = {x[2]: n["id"] for n in g.nodes.values() if n["type"] == "leak" for x in n["notes"]}
    flagged += [(t_end, "ALERT", line, leak_refs.get(line[:700], "")) for line in leaks]
    flagged += [(-1.0, "WARN", line, "") for line in launch_warns]
    for n in g.nodes.values():
        if n["type"] == "net":
            flagged += [(x[1], x[0], x[2], n["id"]) for x in n["notes"]]
    prev = previous_keys(alertlog)
    findings = group_findings(flagged, prev[1] if prev else None)
    new_count = sum(1 for g in findings for it in g["items"] if len(it) > 4 and it[4])
    blocked = bool(re.search(r"Launch refused|launch was refused", text))
    risk = re.search(r"Pre-launch risk score (\d+) \(limit (\d+)\)", text)
    verdict = ("leak" if leaks else "blocked" if blocked else "alert" if alerts or root["sev"] >= 2 else
               "warn" if warns or launch_warns else "tainted" if taint else "clean")
    vm = re.search(r"\[SANDBOX-VERIFY\] (\d+) passed, (\d+) failed", launch_text)
    mm = re.search(r"mode: (\w+)", text) or re.search(r"^wq: (native) launch of ", launch_text, re.M)
    return {"name": gamedir.name, "stamp": stamp, "duration": round(t_end, 1),
            "live": not blocked and is_live(text, alertlog), "built": time.strftime("%H:%M:%S"), "verdict": verdict, "taint": taint,
            "nodes": list(g.nodes.values()), "edges": g.edges, "stats": stats, "alerts": alerts, "warns": warns,
            "events": tl, "findings": findings, "scans": scan_summaries(events),
            "regdiff": run_regdiffs(gamedir / "logs", text, stamp), "launchWarns": len(launch_warns),
            "prev": {"stamp": prev[0], "new": new_count} if prev else None,
            "dir": str(gamedir), "mitre": sorted(mitre.values(), key=lambda m: -m["n"]),
            "meta": {"mode": mm.group(1) if mm else "", "path": game_path, "kill_off": "Kill switch is OFF" in text,
                     "risk": [int(risk.group(1)), int(risk.group(2))] if risk else None,
                     "verify": [int(vm.group(1)), int(vm.group(2))] if vm else None}}


def is_live(text: str, alertlog: Path) -> bool:
    """True while the run is still going: the monitor has not written its end line and the sandbox is alive
    (or, when its pid is unknown, the log was written to in the last 5 minutes)."""
    if "Game process ended" in text:
        return False
    m = re.search(r"\(firejail pid (\d+)", text)
    if m:
        try:
            os.kill(int(m.group(1)), 0)
        except PermissionError:
            return True
        except OSError:
            return False
        try:                                    # the pid is in use: by the sandbox, or by something that reused it?
            return "firejail" in Path(f"/proc/{m.group(1)}/comm").read_text()
        except OSError:
            return True                         # no /proc to ask (not Linux, or hidden): trust the signal
    try:
        return time.time() - alertlog.stat().st_mtime < 300
    except OSError:
        return False


def collapse(g: Graph) -> None:
    """Quiet nodes that look alike become one node with a count, so a run with thousands of files stays readable."""
    kids: dict[str, list[str]] = {}
    for a, b, _k in g.edges:
        kids.setdefault(a, []).append(b)
    drop: set[str] = set()
    # same-named quiet processes
    byname: dict[str, list[str]] = {}
    for nid, n in g.nodes.items():
        if n["type"] == "proc" and n["sev"] == 0 and n["count"] == 1 and not kids.get(nid):
            byname.setdefault(n["label"], []).append(nid)
    for label, ids in byname.items():
        if len(ids) > MERGE_OVER:
            keep = g.nodes[ids[0]]
            keep.update(label=f"{label}  x{len(ids)}", count=len(ids), merged=True, pid="", cmd=f"{len(ids)} processes named {label}")
            drop.update(ids[1:])
    # quiet files of one folder
    for hid, n in list(g.nodes.items()):
        if n["type"] != "hub":
            continue
        quiet = [c for c in kids.get(hid, []) if g.nodes[c]["type"] == "file" and g.nodes[c]["sev"] == 0 and not g.nodes[c]["badges"]]
        if len(quiet) > FILES_PER_DIR:
            keep = g.nodes[quiet[0]]
            new = sum(1 for c in quiet if g.nodes[c]["new"])
            keep.update(label=f"{len(quiet)} more files", count=len(quiet), merged=True, new=new > 0, path="",
                        fkind="file")
            keep["notes"] = [["INFO", 0, "  ".join(base(g.nodes[c].get("path", "")) for c in quiet[:12]) + (" ..." if len(quiet) > 12 else "")]]
            drop.update(quiet[1:])
    g.edges = [e for e in g.edges if e[0] not in drop and e[1] not in drop]
    g._ek = {(e[0], e[1]) for e in g.edges}
    for d in drop:
        g.nodes.pop(d, None)


def render(data: dict) -> str:
    tpl = Path(__file__).with_name("wq-graph.template.html")
    page = read(tpl)
    if not page:
        raise FileNotFoundError(str(tpl))
    blob = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    blob = blob.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    page = page.replace("__TITLE__", html.escape(f"{data['name']} - run report"))   # before the data: a log line may contain the token
    head, _, tail = page.partition("/*__DATA__*/null")
    return head + blob + tail


LATEST = "graph-latest.html"      # always the newest run of the game: a browser window left open on it follows new runs
IDLE_EXIT = 20 * 60               # the watcher quits this long after the last live run


RUN_LOG = re.compile(r"alerts-\d{8}-\d{6}\.log")


def newest_log(logs: Path) -> Path | None:
    """The newest run's alert log. Scan-only logs (alerts-<time>-scan.log, -yara.log, -prescan.log) are used only when
    no run has been logged, so a scan started after a run does not replace that run's report."""
    every = sorted(logs.glob("alerts-*.log"))
    runs = [p for p in every if RUN_LOG.fullmatch(p.name)]
    return (runs or every or [None])[-1]


def stamped(alertlog: Path) -> Path:
    return alertlog.with_name(alertlog.name.replace("alerts-", "graph-").replace(".log", ".html"))


def write_page(gamedir: Path, alertlog: Path, dests: list[Path], follow: bool = False) -> dict:
    data = build(gamedir, alertlog)
    data["follow"] = follow
    page = render(data)
    for dest in dests:
        tmp = dest.with_name(dest.name + ".tmp")
        tmp.write_text(page, encoding="utf-8")
        os.replace(tmp, dest)                   # a browser reload never sees a half-written page
    return data


def watcher_alive(gamedir: Path) -> bool:
    try:
        pid = int((gamedir / "logs" / ".graph-watch.pid").read_text().strip())
        if pid != os.getpid():
            os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False


def watch(gamedir: Path, every: float = 3.0) -> int:
    """Keep logs/graph-latest.html pointing at the newest run and rewrite it while that run is live, so a browser window
    left open keeps updating, run after run. One watcher per game (a second one exits at once); it quits after
    IDLE_EXIT seconds without a live run."""
    logs = gamedir / "logs"
    lock = logs / ".graph-watch.pid"
    if watcher_alive(gamedir):
        return 0
    try:
        lock.write_text(str(os.getpid()))
    except OSError:
        return 1
    sig, was_live, last_active = None, False, time.time()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))      # let the finally block remove the lock file
    try:
        while time.time() - last_active < IDLE_EXIT:
            al = newest_log(logs)
            if al:
                try:
                    st = al.stat()
                    cur = (al.name, st.st_size, int(st.st_mtime))
                except OSError:
                    cur = None
                if cur != sig or was_live:
                    data = write_page(gamedir, al, [logs / LATEST], follow=True)
                    sig, was_live = cur, data["live"]
                    if not data["live"]:                # run over: also keep its own page
                        write_page(gamedir, al, [stamped(al)], follow=False)
                    else:
                        last_active = time.time()
            time.sleep(every)
    finally:
        try:
            lock.unlink()
        except OSError:
            pass
    return 0


def main(argv: list[str]) -> int:
    args, out, watching, follow = [], None, False, False
    it = iter(argv)
    for a in it:
        if a == "--out":
            out = next(it, None)
        elif a == "--watch":
            watching = True
        elif a == "--follow":                   # the page will be kept current by a watcher that is about to start
            follow = True
        else:
            args.append(a)
    if not args:
        print("usage: wq-graph.py <GAMEDIR> [ALERTLOG] [--out FILE] [--watch] [--follow]", file=sys.stderr)
        return 2
    gamedir = Path(args[0])
    try:
        if watching:
            return watch(gamedir)
        if len(args) > 1 and args[1]:
            alertlog = Path(args[1])
        else:
            alertlog = newest_log(gamedir / "logs")
            if alertlog is None:
                print("wq-graph: no alerts-*.log in", gamedir / "logs", file=sys.stderr)
                return 2
        dests = [Path(out)] if out else [stamped(alertlog), alertlog.with_name(LATEST)]
        write_page(gamedir, alertlog, dests, follow=follow or watcher_alive(gamedir))
    except Exception as e:                      # a failed picture must never break the end of a run
        print(f"wq-graph: could not write the run web: {e}", file=sys.stderr)
        return 1
    print(f"  Run web: {dests[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

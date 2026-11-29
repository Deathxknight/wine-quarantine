#!/usr/bin/env python3
"""wq-livewatch checks. No Wine, firejail or inotifywait needed: the event rules are plain functions, the module
scan is tested against real child processes, and the registry watcher against a fake prefix."""
import importlib.util, io, os, shutil, subprocess, sys, tempfile, time, glob
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lw", HERE / "wq-livewatch.py")
lw = importlib.util.module_from_spec(spec); spec.loader.exec_module(lw)

tmp = Path(tempfile.mkdtemp(prefix="lwtest-"))
prefix, game = tmp / "prefix", tmp / "game"
dc = prefix / "drive_c"
for d in ("users/steamuser/AppData/Local/Temp", "users/steamuser/AppData/Roaming", "users/Public", "ProgramData",
          "windows/Temp", "windows/system32/Tasks", "windows/system32/drivers", "users/steamuser/Start Menu/Programs/Startup"):
    (dc / d).mkdir(parents=True)
(game / "bin").mkdir(parents=True)
ctx = lw.Ctx(str(prefix), str(game))
T = str(dc / "users/steamuser/AppData/Local/Temp")

# ---- clean(): game-controlled text cannot forge a line or hide behind direction overrides
c = lw.clean("a\nALERT\tfake\x1b[2J")
assert "\n" not in c and "\t" not in c and "\x1b" not in c, c
assert "\u202e" not in lw.clean("photo\u202egpj.exe") and "\\u202e" in lw.clean("photo\u202egpj.exe")
assert lw.clean("bad\udcff") and len(lw.clean("x" * 1000)) < 400
buf = io.StringIO(); o = lw.Out(buf); o.emit("WARN", "x\nINFO\tforged")
assert buf.getvalue().count("\n") == 1 and buf.getvalue().startswith("WARN\t")

# ---- where()
w = ctx.where
assert w(f"{T}/a.exe") == "temp"
assert w(str(dc / "users/steamuser/Temp/a")) == "temp" and w(str(dc / "windows/Temp/a")) == "temp"
assert w(str(dc / "users/steamuser/AppData/Roaming/a")) == "AppData"
assert w(str(dc / "users/Public/a")) == "Public" and w(str(dc / "ProgramData/a")) == "ProgramData"
assert w(str(dc / "windows/system32/Tasks/x")) == "tasks" and w(str(dc / "windows/system32/drivers/x.sys")) == "drivers"
assert w(str(dc / "users/steamuser/Start Menu/Programs/Startup/x.exe")) == "startup"
assert w(str(dc / "windows/system32/notepad.exe")) is None and w("/etc/passwd") is None
assert w(str(game / "bin/x")) == "game folder"
assert w(str(tmp / "gamevil/x")) is None                     # prefix match must be on a path boundary

# ---- classify_drop
no = lambda p: None
cd = lambda ev, p, s=no: lw.classify_drop(ctx, ev, p, s)
assert cd("CREATE", f"{T}/dropper.exe")[:2] == ("WARN", "exec")
assert cd("CLOSE_WRITE,CLOSE", f"{T}/x.ps1")[:2] == ("WARN", "script")
assert cd("CREATE", f"{T}/bundle.js") is None                  # Electron noise
assert cd("CREATE", f"{T}/x.lnk") is None
assert cd("CREATE,ISDIR", f"{T}/dir.exe") is None
assert cd("DELETE", f"{T}/x.exe") is None
assert cd("CREATE", str(dc / "windows/system32/Tasks/evil"))[0] == "ALERT"
assert cd("CREATE", str(dc / "windows/system32/drivers/x.sys"))[:2] == ("WARN", "driver")
assert cd("CREATE", str(dc / "windows/system32/drivers/x.txt")) is None
assert cd("CREATE", str(dc / "users/steamuser/Start Menu/Programs/Startup/x.exe")) is None   # monitor.sh covers it
assert cd("CREATE", str(game / "bin/mod.dll"))[1] == "exec" and cd("CLOSE_WRITE", str(game / "bin/mod.dll")) is None
assert cd("CLOSE_WRITE", f"{T}/payload.tmp", lambda p: "pe")[1] == "disguised"
assert "ELF" in cd("MOVED_TO", f"{T}/lib.dat", lambda p: "elf")[2]
assert cd("CREATE", f"{T}/payload.tmp", lambda p: "pe") is None  # not finished writing: sniffed on CLOSE_WRITE instead
assert cd("CLOSE_WRITE", f"{T}/notes.txt", no) is None

# ---- sniff: real files, a FIFO (must not block), a symlink (must not be followed)
pe = Path(T) / "p.tmp"; pe.write_bytes(b"MZ" + b"\0" * 100)
elf = Path(T) / "e.dat"; elf.write_bytes(b"\x7fELF" + b"\0" * 100)
txt = Path(T) / "t.txt"; txt.write_bytes(b"hello world " * 20)
tiny = Path(T) / "tiny.tmp"; tiny.write_bytes(b"MZ")
assert (lw.sniff(str(pe)), lw.sniff(str(elf)), lw.sniff(str(txt)), lw.sniff(str(tiny))) == ("pe", "elf", None, None)
fifo = Path(T) / "pipe.tmp"; os.mkfifo(fifo)
t0 = time.time(); assert lw.sniff(str(fifo)) is None and time.time() - t0 < 1, "FIFO blocked the sniffer"
link = Path(T) / "link.tmp"; link.symlink_to(pe)
assert lw.sniff(str(link)) is None
assert lw.sniff(str(Path(T) / "gone.tmp")) is None

# ---- event lines, dedupe, cap, the game-folder top level belongs to monitor.sh
assert lw.parse_event_line("CLOSE_WRITE,CLOSE|/a/b|c\n") == ("CLOSE_WRITE,CLOSE", "/a/b|c")
assert lw.parse_event_line("tail of a name with newline") is None and lw.parse_event_line("CREATE|relative") is None
buf = io.StringIO(); o = lw.Out(buf); seen = set()
line = f"CREATE|{T}/x.exe\n"
lw.handle_event(ctx, o, seen, line); lw.handle_event(ctx, o, seen, line)
assert buf.getvalue().count("\n") == 1                                # same file twice: once
lw.handle_event(ctx, o, seen, f"CREATE|{game}/top.exe\n")             # directly in the game folder: not ours
lw.handle_event(ctx, o, seen, f"CLOSE_WRITE,CLOSE|{pe}\n")            # real file, real sniff
assert "Windows executable saved as .tmp" in buf.getvalue() and "top.exe" not in buf.getvalue()
buf = io.StringIO(); o = lw.Out(buf); seen = set()
for i in range(lw.WARN_CAP + 40):
    lw.handle_event(ctx, o, seen, f"CREATE|{T}/f{i}.exe\n")
lw.handle_event(ctx, o, seen, f"CREATE|{dc}/windows/system32/Tasks/t\n")
v = buf.getvalue().splitlines()
assert sum(l.startswith("WARN") for l in v) == lw.WARN_CAP and o.suppressed["drops"] == 40
assert v[-1].startswith("ALERT"), "an ALERT is never capped"

# ---- registry
HIVE_OLD = r'''WINE REGISTRY Version 2
;; All keys relative to \\User\\S-1-5-21-0-0-0-1000

#arch=win64

[Software\\Microsoft\\Windows\\CurrentVersion\\Run] 1700000000
#time=1d9aaaaaaaaaaaa
"Steam"="C:\\Steam\\steam.exe -silent"

[Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Foo] 1700000001
"DisplayName"="Foo"

[Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon] 1700000002
"Shell"="explorer.exe"
"Userinit"="C:\\windows\\system32\\userinit.exe,"
'''
HIVE_NEW = HIVE_OLD + r'''
[Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce] 1700000100
"upd"="C:\\users\\steamuser\\AppData\\Roaming\\upd.exe"

[Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe] 1700000101
"Debugger"="C:\\evil.exe"
"Other"="x"

[Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows] 1700000102
"AppInit_DLLs"=hex(2):43,00,3a,00,5c,00,78,00,2e,00,64,00,6c,00,6c,00,\
  00,00
"LoadAppInit_DLLs"=dword:00000001

[Environment] 1700000103
"UserInitMprLogonScript"="C:\\x.bat"
"TEMP"="C:\\temp"

[System\\CurrentControlSet\\Services\\EasyAntiCheat] 1700000104
"ImagePath"="C:\\eac\\eac.exe"
'''
old = lw.parse_hive(HIVE_OLD)
assert len(old) == 3 and ("software\\microsoft\\windows\\currentversion\\run", "steam") in old
assert not any("uninstall" in k[0] for k in old)                         # only persistence keys are kept
d = dict((m.split(":")[0], l) for l, m in lw.diff_hive(old, lw.parse_hive(HIVE_NEW)))
msgs = [m for _, m in lw.diff_hive(old, lw.parse_hive(HIVE_NEW))]
assert any("RunOnce" in m and "upd.exe" in m for m in msgs)
assert any("debugger hijack" in m and "evil.exe" in m for m in msgs) and not any("Other" in m for m in msgs)
assert any("AppInit_DLLs" in m and "x.dll" in m for m in msgs)           # hex(2) decoded
assert not any("LoadAppInit" in m for m in msgs)
assert any("logon script" in m for m in msgs) and not any("TEMP" in m for m in msgs)
lvl = {m.split("(")[1].split(")")[0]: l for l, m in lw.diff_hive(old, lw.parse_hive(HIVE_NEW))}
assert lvl["autorun"] == "ALERT" and lvl["service"] == "WARN"
assert lw.diff_hive(old, old) == []                                       # nothing changed: nothing said
changed = HIVE_OLD.replace('"Steam"="C:\\\\Steam\\\\steam.exe -silent"', '"Steam"="C:\\\\evil.exe"')
assert [m for l, m in lw.diff_hive(old, lw.parse_hive(changed))][0].startswith("Registry persistence changed")
wl = HIVE_OLD.replace("explorer.exe", "evil.exe")
assert any("Winlogon" in m for _, m in lw.diff_hive(old, lw.parse_hive(wl)))
fresh = lw.parse_hive(HIVE_OLD, fresh=True)
assert not any("winlogon" in k[0] for k in fresh) and any("run" in k[0] for k in fresh)   # defaults ignored on a new prefix
# a value name that tries to forge a log line
evil = HIVE_OLD + '\n[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1\n"x\\u202e"="a"\n'
assert all("\n" not in m for _, m in lw.diff_hive({}, lw.parse_hive(evil)))

# ---- process tree + loaded modules, against the real kernel
assert lw.descendants(os.getpid()) == []
kid = subprocess.Popen(["sleep", "6"])
try:
    assert kid.pid in lw.descendants(os.getpid())
    # a library copied to /tmp and loaded, and one loaded and then deleted
    libs = glob.glob("/lib/x86_64-linux-gnu/libz.so.1") + glob.glob("/usr/lib/x86_64-linux-gnu/libz.so.1")
    if libs:
        d1 = Path(tempfile.mkdtemp(prefix="lwmod-")); a = d1 / "evilmod.so"; b = d1 / "gonemod.so"
        shutil.copy(libs[0], a); shutil.copy(libs[0], b)
        child = subprocess.Popen([sys.executable, "-c",
            f"import ctypes,os,time; ctypes.CDLL({str(a)!r}); ctypes.CDLL({str(b)!r}); os.unlink({str(b)!r}); time.sleep(6)"])
        time.sleep(1.5)
        buf = io.StringIO(); o = lw.Out(buf)
        lw.scan_modules(ctx, o, os.getpid(), set(), {})
        child.kill(); child.wait()
        got = buf.getvalue()
        assert "temporary folder" in got and "evilmod.so" in got, got
        assert "deleted" in got and "gonemod.so" in got, got
        assert "libz" not in got                                         # ordinary system libraries stay quiet
    else:
        print("libz not found: module-scan check skipped")
finally:
    kid.kill(); kid.wait()
assert lw.classify_module(ctx, "r--p", "/tmp/x.so") is None            # not executable
assert lw.classify_module(ctx, "r-xp", "/tmp/.mount_abc/lib.so") is None  # AppImage mount
assert lw.classify_module(ctx, "r-xp", f"{T}/x.dll")[1] == "temp"
assert lw.classify_module(ctx, "r-xp", "/usr/lib/libc.so.6") is None

# ---- the whole program against a fake prefix: registry change while the "game" runs
(prefix / "user.reg").write_text(HIVE_OLD)
game_proc = subprocess.Popen(["sleep", "7"])
run = subprocess.Popen([sys.executable, str(HERE / "wq-livewatch.py"), "--prefix", str(prefix), "--game", str(game),
                        "--root-pid", str(game_proc.pid), "--interval", "0.5", "--checks", "registry,modules"],
                       stdout=subprocess.PIPE, text=True)
time.sleep(1.5)
(prefix / "user.reg").write_text(HIVE_NEW)
game_proc.kill(); game_proc.wait()
outp, _ = run.communicate(timeout=20)
lines = outp.splitlines()
assert lines[0].startswith("INFO\tlivewatch started") and run.returncode == 0, outp
assert any(l.startswith("ALERT\tRegistry persistence added (autorun)") and "RunOnce" in l for l in lines), outp
assert all(l.split("\t")[0] in ("INFO", "WARN", "ALERT") and l.count("\t") == 1 for l in lines), "malformed event line"

# ---- fast process check
import re
msrc = (HERE / "monitor.sh").read_text()
m = re.search(r"^SUSPICIOUS_PROCS='(.*)'$", msrc, re.M)
assert m, "SUSPICIOUS_PROCS not found in monitor.sh"
RX = re.compile("^(" + m.group(1) + r")(\.exe)?$", re.I)             # exactly what monitor.sh builds and passes in
J = lambda argv0, cmd, comm="": lw.judge_proc(RX, argv0, cmd, comm)
assert J("C:\\windows\\system32\\powershell.exe", "C:\\windows\\system32\\powershell.exe -enc AAA")
assert J("cmd.exe", "cmd.exe /c whoami") and J("MSHTA.EXE", "MSHTA.EXE x.hta") and J("", "", "certutil.exe")
assert J("C:\\Program Files\\x\\curl.exe", "C:\\Program Files\\x\\curl.exe -o a")        # a space in the path
assert not J("C:\\game\\game.exe", "C:\\game\\game.exe -windowed")
assert not J("sync.exe", "sync.exe") and not J("network.exe", "network.exe")             # anchored, not a substring match
assert not J("wineserver", "wineserver -p") and not J("", "")
sig = {}
assert lw.needs_judging(sig, 10, 1, "bash -c x") is True            # a new program
assert lw.needs_judging(sig, 10, 1, "bash -c x") is False           # same one, already judged
assert lw.needs_judging(sig, 11, 10, "bash -c x") is False          # forked child still showing its parent's command line
assert lw.needs_judging(sig, 11, 10, "sleep 1") is True             # ...it exec'd: now it is judged as what it is
assert lw.needs_judging(sig, 12, 99, "bash -c x") is True           # same text but an unknown parent: judged

# a real transient process: copy of sleep called mshta.exe that lives 0.8 s, caught by a fast check running at 20 Hz
fake = tmp / "mshta.exe"; shutil.copy("/bin/sleep", fake)
buf = io.StringIO(); o = lw.Out(buf, lw.Scorer(str(tmp / "score1")))
stop = lw.threading.Event()
th = lw.threading.Thread(target=lw.procs_thread, args=(o, stop, os.getpid(), RX, "WARN", 0.05), daemon=True); th.start()
time.sleep(0.2)
kid = subprocess.Popen([str(fake), "0.8"]); kid.wait()
sh = subprocess.Popen(["sh", "-c", "/bin/sleep 0.3; true"]); sh.wait()          # sh itself is not on the list
time.sleep(0.3); stop.set(); th.join(2)
got = buf.getvalue().splitlines()
assert len(got) == 1 and got[0].startswith("WARN\tSuspicious process caught by the fast check") and "mshta.exe" in got[0], got
assert (tmp / "score1").read_text() == "live_proc 1\n"
# the same thing at ALERT level is an ALERT and scores 5
buf = io.StringIO(); o = lw.Out(buf, lw.Scorer(str(tmp / "score2")))
o.finding("procs", "ALERT", "proc", "x"); o.finding("procs", "ALERT", "proc", "y")
assert (tmp / "score2").read_text() == "live_proc 5\n"                           # once per kind

# score file: never follows a symlink, never raises
victim = tmp / "victim"; victim.write_text("keep"); (tmp / "lnk").symlink_to(victim)
lw.Scorer(str(tmp / "lnk")).add("exec", "WARN"); assert victim.read_text() == "keep"
lw.Scorer("/nonexistent/dir/score").add("exec", "WARN")
sc = lw.Scorer(str(tmp / "score3"))
for kind, lvl in (("exec", "WARN"), ("disguised", "WARN"), ("exec", "WARN"), ("reg_persist", "ALERT")):
    sc.add(kind, lvl)
assert (tmp / "score3").read_text() == "live_exec 1\nlive_disguised 2\nlive_reg_persist 5\n"

# whole program: registry ALERT + a transient process + scoring, and the real consumer of the score file reads it back
(prefix / "user.reg").write_text(HIVE_OLD)
score = tmp / "run-score"; score.write_text("")
game_proc = subprocess.Popen(["sleep", "8"])
run = subprocess.Popen([sys.executable, str(HERE / "wq-livewatch.py"), "--prefix", str(prefix), "--game", str(game),
                        "--root-pid", str(os.getpid()), "--interval", "0.5", "--proc-interval", "0.05",
                        "--checks", "registry,procs", "--proc-re", RX.pattern, "--score-file", str(score)],
                       stdout=subprocess.PIPE, text=True)
time.sleep(1.0)
transient = subprocess.Popen([str(fake), "1"]); (prefix / "user.reg").write_text(HIVE_NEW); transient.wait()
time.sleep(1.2); run.terminate(); outp, _ = run.communicate(timeout=10); game_proc.kill(); game_proc.wait()
assert "livewatch started (checks: registry, procs" in outp, outp
assert "ALERT\tRegistry persistence added (autorun)" in outp and "WARN\tSuspicious process caught by the fast check" in outp, outp
rs = subprocess.run(["bash", "-c", f'source "{HERE}/lib-runtime.sh"; runtime_run_score "{score}"'],
                    capture_output=True, text=True)
pts, kinds = rs.stdout.split(None, 1)
assert int(pts) >= 6 and "live_reg_persist" in kinds and "live_proc" in kinds, rs.stdout + rs.stderr
# no rule given or a broken one: the check turns itself off and says so
r = subprocess.run([sys.executable, str(HERE / "wq-livewatch.py"), "--prefix", str(prefix), "--root-pid", "999999",
                    "--checks", "procs"], capture_output=True, text=True)
assert "fast process check is OFF" in r.stdout, r.stdout
r = subprocess.run([sys.executable, str(HERE / "wq-livewatch.py"), "--prefix", str(prefix), "--root-pid", "999999",
                    "--checks", "procs", "--proc-re", "(unclosed"], capture_output=True, text=True)
assert "does not compile" in r.stdout and r.returncode == 0, r.stdout

# bash hook: monitor.sh still parses
assert subprocess.run(["bash", "-n", str(HERE / "monitor.sh")]).returncode == 0
shutil.rmtree(tmp, ignore_errors=True)
print("livewatch: ok")

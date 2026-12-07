"""Tests for the scan progress bar's data (wq_core.read_scan_progress and friends). No Qt, no firejail."""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wq_core as core  # noqa: E402

NOW = float(int(time.time()))
ME = os.getpid()


def game() -> Path:
    d = Path(tempfile.mkdtemp()) / "G"
    (d / "logs").mkdir(parents=True)
    return d


def put(d: Path, line: str, age: float = 0.0) -> None:
    f = d / "logs" / core.SCAN_PROGRESS_NAME
    f.write_text(line)
    t = time.time() - age
    os.utime(f, (t, t))


def rec(phase="capa", done=1, total=4, label="a.exe (file 2 of 4)", pstart=int(NOW) - 90, istart=int(NOW) - 30, limit=120, pid=ME, ver="v1"):
    return "\t".join(str(x) for x in (ver, phase, done, total, label, pstart, istart, limit, pid)) + "\n"


# no file -> no bar
d = game()
assert core.read_scan_progress(d, NOW) is None

# a normal capa record
put(d, rec())
p = core.read_scan_progress(d, NOW)
assert p and (p.phase, p.name, p.done, p.total, p.label) == ("capa", "capa", 1, 4, "a.exe (file 2 of 4)")
assert p.item_limit == 120 and p.pid == ME

# things that must be ignored: wrong version, short or long record, unknown phase, non-numbers, negative numbers
for bad in (rec(ver="v2"), rec(phase="evil"), rec(done="x"), rec(total="-1"), rec(limit="1e3"), rec(pid="abc"),
            "v1\tcapa\t1\t4\tlabel\n", rec() .rstrip("\n") + "\textra\n", "", "\n", "garbage"):
    put(d, bad)
    assert core.read_scan_progress(d, NOW) is None, repr(bad)

# the writer is gone (pid not running) -> the bar must not linger after a crash or kill
put(d, rec(pid=2_999_999_999))
assert core.read_scan_progress(d, NOW) is None
put(d, rec(pid=0))
assert core.read_scan_progress(d, NOW) is None
put(d, rec(pid=1))
assert core.read_scan_progress(d, NOW) is None          # init is always alive: not a valid writer

# a day-old leftover, even with a live pid, and an oversized file
put(d, rec(), age=25 * 3600)
assert core.read_scan_progress(d, NOW) is None
put(d, rec(label="x" * 6000))
assert core.read_scan_progress(d, NOW) is None

# the label is data from file names the game chose: control characters become spaces, length is capped
put(d, rec(label="evil\x1b[31mname\x07" + "y" * 300))
p = core.read_scan_progress(d, NOW)
assert p and "\x1b" not in p.label and "\x07" not in p.label and len(p.label) <= 120
put(d, rec(label="a\rb"))                                  # a CR splits the record: ignored, never shown half-parsed
assert core.read_scan_progress(d, NOW) is None
put(d, rec(label="-"))
assert core.read_scan_progress(d, NOW).label == ""        # "-" is the shell's stand-in for no label

# a second line is ignored, the first one counts
put(d, rec() + rec(phase="yara"))
assert core.read_scan_progress(d, NOW).phase == "capa"

# bar value: unknown total -> None (busy bar)
put(d, rec(phase="static", done=0, total=0, istart=0, limit=0))
p = core.read_scan_progress(d, NOW)
assert core.scan_progress_value(p, NOW) is None
assert core.scan_progress_text(p, NOW).startswith("Static checks: ")

# yara: plain fraction of the work, no item creep
put(d, rec(phase="yara", done=250, total=1000, label="scanning: 19 of 42 files done", istart=0, limit=0))
p = core.read_scan_progress(d, NOW)
assert core.scan_progress_value(p, NOW) == 250
assert "of up to" not in core.scan_progress_text(p, NOW)

# capa: 1 of 4 files done, and the current file has used 30 of its 120 seconds -> 25% + (0.25 of one quarter)
put(d, rec())
p = core.read_scan_progress(d, NOW)
assert core.scan_progress_value(p, NOW) == int((1 / 4 + 0.25 / 4) * 1000)
# the running file never counts for more than 90% of its share, however long it has been running
assert core.scan_progress_value(p, NOW + 10_000) == int((1 / 4 + 0.9 / 4) * 1000)
# a clock that is behind the item's start does not make the bar go backwards
assert core.scan_progress_value(p, NOW - 500) == int(1 / 4 * 1000)
# all done: exactly full, and done > total is clamped
put(d, rec(done=4, total=4, istart=0, limit=0))
assert core.scan_progress_value(core.read_scan_progress(d, NOW), NOW) == 1000
put(d, rec(done=9, total=4, istart=0, limit=0))
assert core.scan_progress_value(core.read_scan_progress(d, NOW), NOW) == 1000

# text: what, which file, how long
put(d, rec())
t = core.scan_progress_text(core.read_scan_progress(d, NOW), NOW)
assert t == "capa: a.exe (file 2 of 4) · 30s of up to 2:00 for this file · 1:30 in", t

print("scanprogress: ok")

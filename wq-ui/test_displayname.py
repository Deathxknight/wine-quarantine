"""Display names: rename in the list without touching the game's folder. No Qt needed."""
import os, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import wq_core as c

q = Path(tempfile.mkdtemp())
for n in ("HalfSwordUE5", "Hades"):
    (q / n / "game").mkdir(parents=True); (q / n / "game.conf").write_text("EXE=a.exe\n"); (q / n / "launch-quarantine.sh").touch()
before = {p.name for p in q.iterdir()}

# default: the folder name
gs = {g.name: g for g in c.scan_games(q)}
assert gs["Hades"].title == "Hades" and gs["Hades"].label == ""

# set, read back through scan_games, folder and conf untouched
assert c.write_title(q / "HalfSwordUE5", "  Half   Sword\t(UE5)  ") == "Half Sword (UE5)"
gs = {g.name: g for g in c.scan_games(q)}
assert gs["HalfSwordUE5"].title == "Half Sword (UE5)" and gs["HalfSwordUE5"].name == "HalfSwordUE5"
assert {p.name for p in q.iterdir()} == before                         # no folder renamed
assert (q / "HalfSwordUE5" / "game.conf").read_text() == "EXE=a.exe\n"  # conf not rewritten
assert not (q / "HalfSwordUE5" / ".display-name.tmp").exists()
print("set / read / folder untouched: ok")

# clearing: empty text, or the folder name itself, removes the file
assert c.write_title(q / "HalfSwordUE5", "") == "" and not (q / "HalfSwordUE5" / "display-name").exists()
c.write_title(q / "Hades", "Hades II")
assert c.write_title(q / "Hades", "Hades") == "" and c.read_title(q / "Hades") == ""
assert c.write_title(q / "Hades", "") == ""                              # clearing when there is nothing is fine
print("clear: ok")

# hostile text: control chars, newlines, ANSI, absurd length, unicode
assert c.clean_title("a\nb\r\nc") == "a b c"
assert c.clean_title("\x1b[31mred\x00\x07") == "[31mred"                 # the escape and NUL/BEL are gone
assert c.clean_title("x" * 500) == "x" * c.MAX_TITLE
assert c.clean_title("Zelda — Tears of the Kingdom 日本語 🎮") == "Zelda — Tears of the Kingdom 日本語 🎮"
assert c.clean_title("   \n\t ") == ""
print("clean_title: ok")

# a symlinked display-name is never followed, for reading or writing
secret = q / "secret.txt"; secret.write_text("TOP SECRET\n")
(q / "Hades" / "display-name").symlink_to(secret)
assert c.read_title(q / "Hades") == ""
c.write_title(q / "Hades", "Safe")
assert secret.read_text() == "TOP SECRET\n" and c.read_title(q / "Hades") == "Safe"
assert not (q / "Hades" / "display-name").is_symlink()
print("symlinks: ok")

# garbage in the file (binary, multi-line, huge) is read as a clean single line
(q / "Hades" / "display-name").write_bytes(b"\xff\xfe good name\nsecond line\n" + b"z" * 5000)
t = c.read_title(q / "Hades"); assert "second" not in t and len(t) <= c.MAX_TITLE and "good name" in t
(q / "Hades" / "display-name").write_bytes(b"")
assert c.read_title(q / "Hades") == "" and c.read_title(q / "nope") == ""
print("garbage file: ok")

# Game objects built the old way (positional, no label) still work
g = c.Game("X", q / "X", {}, True); assert g.title == "X"
print("\nALL DISPLAY-NAME TESTS PASSED")

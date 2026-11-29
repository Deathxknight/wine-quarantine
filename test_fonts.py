"""wq_fonts checks that need no Qt: font sniffing, family names, the stylesheet override and file naming.
(Registering fonts with QFontDatabase and the Settings dialog need a display; try them by hand.)"""
import sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import wq_fonts as f

tmp = Path(tempfile.mkdtemp())

# looks_like_font: magic number, extension, size
ttf = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
if ttf.is_file():
    assert f.looks_like_font(ttf)
    assert f.read_family(ttf) == "DejaVu Sans", f.read_family(ttf)
    renamed = tmp / "fake.ttf"
    renamed.write_bytes(b"PK\x03\x04" + b"0" * 100)                      # a zip called .ttf
    assert not f.looks_like_font(renamed)
    assert f.read_family(renamed) is None
    wrong_ext = tmp / "font.txt"
    wrong_ext.write_bytes(ttf.read_bytes())
    assert not f.looks_like_font(wrong_ext)
    trunc = tmp / "trunc.otf"
    trunc.write_bytes(b"OTTO" + b"\x00" * 6)                              # right magic, nothing behind it
    assert f.looks_like_font(trunc) and f.read_family(trunc) is None       # must not raise
else:
    print("DejaVu not installed: sniffing checks skipped")
assert not f.looks_like_font(tmp / "missing.ttf")
empty = tmp / "empty.ttf"; empty.write_bytes(b"")
assert not f.looks_like_font(empty)

# the family goes into a stylesheet: nothing that could close the string or the rule gets through
for bad in ('Evil"; } * { background: red; } x{"', "a\\b", "x;y", "a{b", "a\nb", "", "   ", "x" * 200):
    assert f.safe_family(bad) is None, bad
assert f.safe_family("  Fira Code ") == "Fira Code"
assert f.safe_family("Pixelify Sans") == "Pixelify Sans"

# override_qss: empty without a pick, empty if the font is gone, logs rule optional
assert f.override_qss("", ["A"]) == ""
assert f.override_qss("A", ["B"]) == ""                                   # file deleted: theme font comes back
assert f.override_qss('x"; }', None) == ""
q = f.override_qss("A B", ["A B"], logs=True)
assert q.count("{") == q.count("}") and '"A B"' in q and "#console" in q
q2 = f.override_qss("A B", ["A B"], logs=False)
assert "#console" not in q2 and q2.startswith("* {")
assert q.index("*") < q.index("#console")                                 # global rule first, panes after

# unique_dest never overwrites and strips any path the name carries
d = tmp / "fonts"; d.mkdir()
a = f.unique_dest(d, "My.TTF"); assert a.name == "My.ttf"; a.write_bytes(b"x")
b = f.unique_dest(d, "My.TTF"); assert b.name == "My-2.ttf"; b.write_bytes(b"x")
assert f.unique_dest(d, "My.ttf").name == "My-3.ttf"
assert f.unique_dest(d, "../../etc/evil.ttf").parent == d

print("fonts: ok")

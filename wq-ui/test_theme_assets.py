"""Theme art checks: every @assets reference exists, nine-slice numbers fit the image, no orphan PNGs,
background images stay small, QSS braces balance, and the Minecraft theme degrades without its font.
Slice checks need Pillow (skipped without it). Qt-free."""
import re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import wq_core as c
import wq_themes as th

used = set()
for t in th.THEME_LIST:
    assert t.qss.count("{") == t.qss.count("}"), (t.id, "unbalanced braces")
    for ref in re.findall(r'url\("@assets/([^")]+)"\)', t.qss):
        assert (th.ASSETS_DIR / ref).is_file(), (t.id, ref)
        used.add(ref)
    tok, qss = th.resolve_tokens(t, t.mode)
    assert "@" not in c.substitute_tokens(c.BUILTIN_QSS + qss, tok), t.id
orphans = sorted(p.name for p in th.ASSETS_DIR.glob("*.png") if p.name not in used)
assert not orphans, ("unused theme images", orphans)

try:
    from PIL import Image
except ImportError:
    Image = None
    print("Pillow missing: slice checks skipped")
if Image:
    n = 0
    for t in th.THEME_LIST:
        for ref, a, b, cc, d in re.findall(r'border-image:\s*url\("@assets/([^")]+)"\)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)', t.qss):
            w, h = Image.open(th.ASSETS_DIR / ref).size
            top, right, bottom, left = map(int, (a, b, cc, d))
            assert top + bottom < h and left + right < w, (t.id, ref, (w, h), (top, right, bottom, left))
            n += 1
    for p in th.ASSETS_DIR.glob("*.png"):
        assert p.stat().st_size < 600_000, (p.name, "too big for a repo asset")
    print(f"nine-slice geometry ok ({n} border images)")

mc = th.THEMES["minecraft"]
assert mc.qss.split("font-family:")[1].lstrip().startswith('"Monocraft"')        # first choice...
assert "monospace" in mc.qss.split("font-family:")[1].split(";")[0]               # ...with a safe fallback
assert (Path(th.__file__).parent / "tools" / "fetch_fonts.py").is_file()
print("theme assets: ok")

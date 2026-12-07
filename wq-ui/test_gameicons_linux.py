#!/usr/bin/env python3
"""wq_gameicons: icons of native Linux games (embedded in the ELF, from a .desktop file). No Qt."""
import os, struct, sys, tempfile
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wq_gameicons as gi

def png(side, w=None, rgb=(10, 20, 30)):
    w = w or side
    return gi._png(w, side, bytes(rgb + (255,)) * w * side)

def elf(*blobs, pad=4096):
    out = b"\x7fELF" + bytes(60)
    for b in blobs:
        out += os.urandom(pad) + b
    return out + os.urandom(pad)

tmp = Path(tempfile.mkdtemp())
small, big, banner = png(16), png(128, rgb=(200, 0, 0)), png(64, w=640)
mid = png(48)
x = tmp / "g1" / "game"; x.mkdir(parents=True)

# the largest nearly-square PNG wins; glyphs (16 px) and banners are ignored
(x / "Prog").write_bytes(elf(small, mid, banner, big)); os.chmod(x / "Prog", 0o755)
d = gi.icon_from_elf(x / "Prog")
assert d == big, "picked the 128 px image"

# a damaged PNG is skipped, not returned
bad = bytearray(big); bad[60] ^= 0xFF
(x / "Bad").write_bytes(elf(bytes(bad), mid))
assert gi.icon_from_elf(x / "Bad") == mid, "corrupt PNG skipped"
# a PNG cut off at the end of the file
(x / "Cut").write_bytes(b"\x7fELF" + bytes(20) + big[:200])
assert gi.icon_from_elf(x / "Cut") is None
# not an ELF (a script, a Windows exe) is never scanned
(x / "run.sh").write_bytes(b"#!/bin/sh\n" + big); assert gi.icon_from_elf(x / "run.sh") is None
# PNG signature split over two read chunks
old = gi._CHUNK; gi._CHUNK = 4096
(x / "Split").write_bytes(b"\x7fELF" + bytes(4096 - 4 - 3) + big + bytes(100))
assert gi.icon_from_elf(x / "Split") == big, "signature across a chunk edge"
gi._CHUNK = old
assert gi.icon_from_elf(tmp / "nope") is None

# find_icon, native: the game's own binary
g = tmp / "WinBox"; (g / "game").mkdir(parents=True)
(g / "game" / "WinBox").write_bytes(elf(small, big)); os.chmod(g / "game" / "WinBox", 0o755)
data, src = gi.find_icon(g, g / "game" / "WinBox", "WinBox Linux", native=True)
assert data == big and src.endswith("WinBox"), src
# ...and a script launcher whose real binary sits next to it
h = tmp / "Scripted"; (h / "game" / "bin").mkdir(parents=True)
(h / "game" / "start.sh").write_text("#!/bin/sh\n./bin/Game\n"); os.chmod(h / "game" / "start.sh", 0o755)
(h / "game" / "bin" / "Game").write_bytes(elf(big)); os.chmod(h / "game" / "bin" / "Game", 0o755)
(h / "game" / "bin" / "crashhandler").write_bytes(elf(png(256, rgb=(1, 1, 1)))); os.chmod(h / "game" / "bin" / "crashhandler", 0o755)
data, src = gi.find_icon(h, h / "game" / "bin" / "Game", "Scripted", native=True)
assert data == big, src
data, src = gi.find_icon(h, h / "game" / "start.sh", "Scripted", native=True)
assert data is None or src.endswith("Game"), src          # start.sh is in game/, Game in game/bin/: only a same-folder search
# a loose icon.png still beats the binary
(g / "game" / "icon.png").write_bytes(mid)
data, src = gi.find_icon(g, g / "game" / "WinBox", "WinBox Linux", native=True)
assert data == mid and src.endswith("icon.png")

# .desktop: Icon= by name (hicolor tree) and by path; never outside the game folder
k = tmp / "Desk"; (k / "game" / "share" / "icons" / "hicolor" / "256x256" / "apps").mkdir(parents=True)
(k / "game" / "share" / "icons" / "hicolor" / "256x256" / "apps" / "coolgame.png").write_bytes(big)
(k / "game" / "share" / "icons" / "hicolor" / "32x32").mkdir(parents=True)
(k / "game" / "share" / "icons" / "hicolor" / "32x32" / "coolgame.png").write_bytes(mid)
(k / "game" / "cool.desktop").write_text("[Desktop Entry]\nName=Cool\nIcon=coolgame\nExec=./cool\n")
(k / "game" / "cool").write_bytes(b"\x7fELF" + bytes(100)); os.chmod(k / "game" / "cool", 0o755)
data, src = gi.find_icon(k, k / "game" / "cool", "Cool", native=True)
assert data == big and src.endswith("cool.desktop"), src
(k / "game" / "cool.desktop").write_text("[Desktop Entry]\nIcon=/etc/hostname\n")
assert gi.icon_from_desktop(k / "game" / "cool.desktop", k / "game") is None
(k / "game" / "cool.desktop").write_text("[Other]\nIcon=coolgame\n")
assert gi.icon_from_desktop(k / "game" / "cool.desktop", k / "game") is None
# a Windows game is untouched by all this
w = tmp / "Win"; (w / "game").mkdir(parents=True); (w / "game" / "a.exe").write_bytes(b"MZ")
assert gi.find_icon(w, w / "game" / "a.exe", "Win") == (None, "")
print("linux game icons: ok")

"""wq_gameicons: icon out of a PE's resources, ICO files, fallbacks, and hostile input. No Qt needed."""
import os, struct, sys, tempfile, zlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import wq_gameicons as gi


def png_pixels(png):
    """Tiny PNG reader for what gi._png writes (8-bit RGBA, filter 0): -> (w, h, rgba bytes)."""
    assert png.startswith(gi.PNG_SIG)
    pos, idat, w, h = 8, b"", 0, 0
    while pos < len(png):
        n, tag = struct.unpack(">I4s", png[pos:pos + 8])
        body = png[pos + 8:pos + 8 + n]
        assert struct.unpack(">I", png[pos + 8 + n:pos + 12 + n])[0] == zlib.crc32(tag + body) & 0xFFFFFFFF
        if tag == b"IHDR":
            w, h = struct.unpack(">II", body[:8])
        elif tag == b"IDAT":
            idat += body
        pos += 12 + n
    raw = zlib.decompress(idat)
    return w, h, b"".join(raw[y * (w * 4 + 1) + 1:(y + 1) * (w * 4 + 1)] for y in range(h))


def dib32(w, h, px):                      # px(x, y) -> (r, g, b, a); bottom-up, plus an all-zero AND mask
    hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    body = b"".join(bytes(px(x, y)[2::-1]) + bytes([px(x, y)[3]]) for y in range(h - 1, -1, -1) for x in range(w))
    return hdr + body + b"\0" * (((w + 31) // 32) * 4 * h)


def dib8(w, h, palette, idx, mask_bits=None):   # palette [(r,g,b)], idx(x, y) -> palette index; mask(x, y) 1 = transparent
    hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 8, 0, 0, 0, 0, len(palette), 0)
    pal = b"".join(bytes([b, g, r, 0]) for r, g, b in palette)
    row = ((w * 8 + 31) // 32) * 4
    pix = b"".join(bytes(idx(x, y) for x in range(w)).ljust(row, b"\0") for y in range(h - 1, -1, -1))
    mrow = ((w + 31) // 32) * 4
    mask = b""
    for y in range(h - 1, -1, -1):
        r = bytearray(mrow)
        for x in range(w):
            if mask_bits and mask_bits(x, y):
                r[x // 8] |= 0x80 >> (x % 8)
        mask += bytes(r)
    return hdr + pal + pix + mask


def build_pe(icons, group_extra=()):
    """A minimal PE32+ with .rsrc: RT_ICON entries `icons` {id: bytes} and one RT_GROUP_ICON listing them.
    Returns file bytes. Layout: headers 0x400, .rsrc at file offset 0x400 / rva 0x1000."""
    def group_blob():
        ents = b""
        for rid, (w, bits) in group_extra:
            ents += struct.pack("<BBBBHHIH", w if w < 256 else 0, w if w < 256 else 0, 0, 0, 1, bits, 0, rid)
        return struct.pack("<HHH", 0, 1, len(group_extra)) + ents

    leaves = [(3, rid, data) for rid, data in sorted(icons.items())] + [(14, 1, group_blob())]
    types = sorted({t for t, _, _ in leaves})
    # build the tree with offsets computed in two passes
    def dir_bytes(entries):          # entries [(id, off, is_dir)]
        out = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries))
        for i, off, d in entries:
            out += struct.pack("<II", i, off | (0x80000000 if d else 0))
        return out
    # sizes
    blobs = [d for _, _, d in leaves]
    pos = {}
    cur = 0
    root_sz = 16 + 8 * len(types)
    cur = root_sz
    type_off = {}
    for t in types:
        type_off[t] = cur
        cur += 16 + 8 * sum(1 for lt, _, _ in leaves if lt == t)
    name_off = {}
    for t, rid, _ in leaves:
        name_off[(t, rid)] = cur
        cur += 16 + 8
    leaf_off = {}
    for t, rid, _ in leaves:
        leaf_off[(t, rid)] = cur
        cur += 16
    data_start = (cur + 3) & ~3
    data_off = {}
    d = data_start
    for t, rid, data in leaves:
        data_off[(t, rid)] = d
        d += (len(data) + 3) & ~3
    rs = bytearray(d)
    rs[0:root_sz] = dir_bytes([(t, type_off[t], True) for t in types])
    for t in types:
        ents = [(rid, name_off[(t, rid)], True) for lt, rid, _ in leaves if lt == t]
        rs[type_off[t]:type_off[t] + 16 + 8 * len(ents)] = dir_bytes(ents)
    for t, rid, data in leaves:
        rs[name_off[(t, rid)]:name_off[(t, rid)] + 24] = dir_bytes([(0x409, leaf_off[(t, rid)], False)])
        rs[leaf_off[(t, rid)]:leaf_off[(t, rid)] + 16] = struct.pack("<IIII", 0x1000 + data_off[(t, rid)], len(data), 0, 0)
        rs[data_off[(t, rid)]:data_off[(t, rid)] + len(data)] = data
    opt_size = 112 + 16 * 8
    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 1, 0, 0, 0, opt_size, 0x22)
    o = 0x98
    struct.pack_into("<H", hdr, o, 0x20B)
    struct.pack_into("<I", hdr, o + 108, 16)                        # NumberOfRvaAndSizes
    struct.pack_into("<II", hdr, o + 112 + 2 * 8, 0x1000, len(rs))  # resource directory
    sec = o + opt_size
    struct.pack_into("<8sIIII", hdr, sec, b".rsrc", len(rs), 0x1000, len(rs), 0x400)
    return bytes(hdr) + bytes(rs)


tmp = Path(tempfile.mkdtemp())

# 1. 32-bit icon with real alpha, round trip through PE -> PNG
px = lambda x, y: (255, 0, 0, 255) if x < 8 else (0, 0, 255, 128)
pe = build_pe({1: dib32(16, 16, px)}, group_extra=[(1, (16, 32))])
(tmp / "a.exe").write_bytes(pe)
png = gi.icon_from_pe(tmp / "a.exe")
assert png, "no icon from a plain 32-bit PE"
w, h, rgba = png_pixels(png)
assert (w, h) == (16, 16)
assert rgba[0:4] == bytes([255, 0, 0, 255]) and rgba[(15 * 16 + 15) * 4:(15 * 16 + 15) * 4 + 4] == bytes([0, 0, 255, 128])
print("32-bit alpha icon: ok")

# 2. paletted icon + AND mask (no alpha channel): the mask makes the corner transparent; bottom-up order is right
pal = [(10, 20, 30), (200, 100, 50)]
d8 = dib8(8, 8, pal, lambda x, y: 1 if y == 0 else 0, lambda x, y: 1 if (x, y) == (7, 7) else 0)
(tmp / "b.exe").write_bytes(build_pe({5: d8}, group_extra=[(5, (8, 8))]))
w, h, rgba = png_pixels(gi.icon_from_pe(tmp / "b.exe"))
assert rgba[0:4] == bytes([200, 100, 50, 255])                       # row 0 is the TOP row
assert rgba[(1 * 8) * 4:(1 * 8) * 4 + 4] == bytes([10, 20, 30, 255])
assert rgba[(7 * 8 + 7) * 4 + 3] == 0 and rgba[(7 * 8 + 6) * 4 + 3] == 255
print("8-bit + mask icon: ok")

# 3. the biggest image of the group wins, and an embedded PNG is passed through untouched
small = dib32(16, 16, px)
big = gi._png(64, 64, bytes([1, 2, 3, 255]) * 64 * 64)
(tmp / "c.exe").write_bytes(build_pe({1: small, 2: big}, group_extra=[(1, (16, 32)), (2, (64, 32))]))
assert gi.icon_from_pe(tmp / "c.exe") == big
print("picks the largest, PNG passthrough: ok")

# 4. hostile / broken input never raises and gives None
for name, data in {
    "empty": b"", "mz": b"MZ", "text": b"hello world" * 100,
    "trunc": pe[:0x420], "nopesig": b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x80) + b"\0" * 0x100,
    "elf": b"\x7fELF" + b"\0" * 200,
}.items():
    (tmp / "bad.exe").write_bytes(data)
    assert gi.icon_from_pe(tmp / "bad.exe") is None, name
assert gi.icon_from_pe(tmp / "does-not-exist.exe") is None
# every dword of the resource tree set to 0xFFFFFFFF in turn, and a directory that points back at itself
for i in range(0, 0x400 + 200, 4):                                    # flip every dword in the resource tree one at a time
    mut = bytearray(pe)
    struct.pack_into("<I", mut, 0x400 + i, 0xFFFFFFFF)
    (tmp / "m.exe").write_bytes(bytes(mut))
    r = gi.icon_from_pe(tmp / "m.exe")
    assert r is None or r.startswith(gi.PNG_SIG)
loop = bytearray(pe)                                                   # root dir entry 0 -> points back at the root
struct.pack_into("<I", loop, 0x400 + 16 + 4, 0x80000000)
(tmp / "loop.exe").write_bytes(bytes(loop))
assert gi.icon_from_pe(tmp / "loop.exe") is None
# real world binaries without icons (pip's launcher stubs, if present)
for p in ("/opt/pipx/shared/lib/python3.12/site-packages/pip/_vendor/distlib/t64.exe",):
    if os.path.exists(p):
        r = gi.icon_from_pe(p)
        assert r is None or r.startswith(gi.PNG_SIG)
print("hostile input: ok")

# 5. .ico file, loose png, junk filtering and candidate order
ico_img = dib32(16, 16, px)
ico = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, len(ico_img), 22) + ico_img
(tmp / "x.ico").write_bytes(ico)
assert gi.icon_from_ico(tmp / "x.ico") and gi.load_loose(tmp / "x.ico").startswith(gi.PNG_SIG)
p = gi._png(32, 32, bytes([9, 9, 9, 255]) * 32 * 32)
(tmp / "y.png").write_bytes(p)
assert gi.load_loose(tmp / "y.png") == p
(tmp / "z.png").write_bytes(gi.PNG_SIG + b"junk")
assert gi.load_loose(tmp / "z.png") is None
g = tmp / "My Game"; (g / "game" / "bin").mkdir(parents=True)
(g / "game" / "bin" / "Launcher.exe").write_bytes(b"MZ")                  # stub with no icon
(g / "game" / "bin" / "RealGame.exe").write_bytes(pe)
(g / "game" / "bin" / "unins000.exe").write_bytes(build_pe({1: big}, group_extra=[(2, (64, 32))]))
data, src = gi.find_icon(g, g / "game" / "bin" / "Launcher.exe", "My Game")
assert data and src.endswith("RealGame.exe"), src                        # skipped the empty stub, never the uninstaller
(g / "game" / "bin" / "mygame.ico").write_bytes(ico)
data, src = gi.find_icon(g, g / "game" / "bin" / "Launcher.exe", "My Game")
assert src.endswith("mygame.ico"), src                                    # a loose icon named after the game beats guessing at exes
n = tmp / "Nat"; (n / "game").mkdir(parents=True); (n / "game" / "run.sh").write_text("#!/bin/sh\n"); (n / "game" / "icon.png").write_bytes(p)
data, src = gi.find_icon(n, n / "game" / "run.sh", "Nat", native=True)
assert data == p and src.endswith("icon.png")
assert gi.find_icon(tmp / "nope", None, "nope") == (None, "")
print("fallbacks: ok")
print("\nALL GAMEICON TESTS PASSED")

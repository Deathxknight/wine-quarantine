"""Game icons for the game list: pull the icon a game ships with out of its program, without Qt.

Windows games carry their icon inside the .exe (PE resources: RT_GROUP_ICON + RT_ICON). This is a small,
strictly bounds-checked reader for exactly that and nothing else, so no third-party parser (pefile, icoutils)
ever touches a file we have not scanned yet. It only reads the headers and the resource section with seeks,
so a multi-GB exe costs a few KB of reading. Anything odd (truncated, absurd sizes, loops) returns None.

Native Linux games: an icon file next to the program (.png / .ico named icon, <game>, ...), a .desktop file's
Icon= entry, and the program itself: an ELF binary or AppImage that carries PNG images (Qt/Electron/Godot-style
resources are stored as plain PNGs) is searched for them. That reader never executes or unpacks the file; it only
looks for PNG signatures, follows each PNG's own chunk lengths with bounds checks and verifies the CRCs.

The result is PNG bytes (we encode PNG ourselves for the DIB case), cached on disk by the caller, so Qt only
ever decodes a PNG that we wrote or that passed the size checks in `_png_ok`.
"""
from __future__ import annotations

import os
import struct
import zlib
from pathlib import Path

RT_ICON, RT_GROUP_ICON = 3, 14

MAX_SECTIONS = 96
MAX_RES_BYTES = 8 * 1024 * 1024        # never read more than this from one resource
MAX_DIR_ENTRIES = 512
MAX_ICON_SIDE = 256
PNG_SIG = b"\x89PNG\r\n\x1a\n"

# executables that are never "the game": their icon would be the wrong picture
_JUNK = ("unins", "uninst", "vc_redist", "vcredist", "dxsetup", "dotnet", "crashhandler", "crashreport",
         "unitycrash", "easyanticheat", "eac", "battleye", "beclient", "createdump", "redist", "ndp",
         "directx", "physx", "oalinst", "notification_helper", "cefsubprocess", "ue4prereq", "ue5prereq",
         "dxwebsetup", "installer_helper", "launcher_helper", "webview2", "setup", "install")


# --- PE resources ----------------------------------------------------------

class _Bad(Exception):
    pass


class _PE:
    def __init__(self, f):
        self.f = f
        self.f.seek(0, 2)
        self.size = self.f.tell()
        self.sections: list[tuple[int, int, int, int]] = []     # va, vsize, raw_ptr, raw_size
        self.rsrc_rva = self.rsrc_size = 0
        self._parse()

    def _read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise _Bad("read outside file")
        self.f.seek(off)
        b = self.f.read(n)
        if len(b) != n:
            raise _Bad("short read")
        return b

    def _parse(self):
        if self._read(0, 2) != b"MZ":
            raise _Bad("not MZ")
        pe_off = struct.unpack("<I", self._read(0x3C, 4))[0]
        if self._read(pe_off, 4) != b"PE\0\0":
            raise _Bad("not PE")
        _machine, nsec, _ts, _sym, _nsym, opt_size, _chr = struct.unpack("<HHIIIHH", self._read(pe_off + 4, 20))
        if not 0 < nsec <= MAX_SECTIONS or opt_size < 96:
            raise _Bad("odd headers")
        opt = pe_off + 24
        magic = struct.unpack("<H", self._read(opt, 2))[0]
        if magic == 0x10B:
            dd = opt + 96
        elif magic == 0x20B:
            dd = opt + 112
        else:
            raise _Bad("odd optional header")
        nrva = struct.unpack("<I", self._read(dd - 4, 4))[0]
        if nrva < 3 or dd + 3 * 8 > opt + opt_size:
            raise _Bad("no resource directory")
        self.rsrc_rva, self.rsrc_size = struct.unpack("<II", self._read(dd + 2 * 8, 8))
        sec = opt + opt_size
        for i in range(nsec):
            _n, vsize, va, rsize, rptr = struct.unpack("<8sIIII", self._read(sec + i * 40, 24))
            self.sections.append((va, vsize, rptr, rsize))
        if not self.rsrc_rva or not self.rsrc_size:
            raise _Bad("no resources")

    def rva_to_off(self, rva: int) -> int:
        for va, vsize, rptr, rsize in self.sections:
            if va <= rva < va + max(vsize, rsize):
                off = rptr + (rva - va)
                if off < self.size:
                    return off
        raise _Bad("rva not in a section")

    # a resource directory: [(id_or_name, is_dir, offset_in_rsrc)]
    def _dir(self, rel: int) -> list[tuple[int, bool, int]]:
        base = self.rva_to_off(self.rsrc_rva)
        hdr = self._read(base + rel, 16)
        n_named, n_id = struct.unpack("<HH", hdr[12:16])
        n = n_named + n_id
        if n > MAX_DIR_ENTRIES:
            raise _Bad("huge directory")
        raw = self._read(base + rel + 16, n * 8)
        out = []
        for i in range(n):
            name, off = struct.unpack("<II", raw[i * 8:i * 8 + 8])
            if name & 0x80000000:            # named entry: not an icon id
                continue
            out.append((name, bool(off & 0x80000000), off & 0x7FFFFFFF))
        return out

    def _first_leaf(self, rel: int, depth: int = 0) -> tuple[int, int]:
        """Walk name -> language levels to the first data entry; returns (rva, size)."""
        if depth > 3:
            raise _Bad("too deep")
        ents = self._dir(rel)
        if not ents:
            raise _Bad("empty")
        _id, is_dir, off = ents[0]
        if is_dir:
            return self._first_leaf(off, depth + 1)
        base = self.rva_to_off(self.rsrc_rva)
        rva, size, _cp, _res = struct.unpack("<IIII", self._read(base + off, 16))
        return rva, size

    def type_entries(self, rtype: int) -> list[tuple[int, int]]:
        """[(resource id, offset of its subtree)] for one resource type."""
        for tid, is_dir, off in self._dir(0):
            if tid == rtype and is_dir:
                return [(i, o) for i, d, o in self._dir(off) if d]
        return []

    def resource(self, rtype: int, rid: int | None = None, nth: int = 0) -> bytes | None:
        ents = self.type_entries(rtype)
        if rid is not None:
            ents = [e for e in ents if e[0] == rid]
        elif nth < len(ents):
            ents = [ents[nth]]
        else:
            return None
        if not ents:
            return None
        rva, size = self._first_leaf(ents[0][1])
        if size <= 0 or size > MAX_RES_BYTES:
            return None
        return self._read(self.rva_to_off(rva), size)


def _pick_entry(group: bytes) -> tuple[int, int] | None:
    """Choose the best image of an icon group: biggest up to 256 px, deepest colour. -> (icon id, side)."""
    if len(group) < 6:
        return None
    _res, typ, count = struct.unpack("<HHH", group[:6])
    if typ != 1 or not 0 < count <= 64 or len(group) < 6 + count * 14:
        return None
    best = None
    for i in range(count):
        w, h, _cc, _r, _pl, bits, _sz, rid = struct.unpack("<BBBBHHIH", group[6 + i * 14:6 + i * 14 + 14])
        side = (w or 256)
        key = (min(side, MAX_ICON_SIDE), bits)
        if best is None or key > best[0]:
            best = (key, rid, side)
    return (best[1], best[2]) if best else None


# --- DIB / PNG -------------------------------------------------------------

def _png(w: int, h: int, rgba: bytes) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b"".join(b"\0" + rgba[y * w * 4:(y + 1) * w * 4] for y in range(h))
    return (PNG_SIG + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def _png_ok(data: bytes) -> bool:
    """An embedded PNG is passed through only if its header looks sane (Vista-style 256 px icons)."""
    if len(data) < 33 or not data.startswith(PNG_SIG) or data[12:16] != b"IHDR" or len(data) > MAX_RES_BYTES:
        return False
    w, h = struct.unpack(">II", data[16:24])
    return 1 <= w <= 512 and 1 <= h <= 512


def dib_to_png(dib: bytes) -> bytes | None:
    """Icon DIB (BITMAPINFOHEADER, height doubled, XOR bitmap then 1-bit AND mask) -> PNG bytes."""
    if len(dib) < 40:
        return None
    hsize, w, h2, planes, bits, comp, _isz, _xp, _yp, clr_used, _imp = struct.unpack("<IiiHHIIiiII", dib[:40])
    if hsize < 40 or hsize > 124 or comp not in (0, 3) or not 1 <= w <= 512 or h2 == 0:
        return None
    h = abs(h2) // 2
    if not 1 <= h <= 512 or bits not in (1, 4, 8, 24, 32):
        return None
    pal_n = 0
    if bits <= 8:
        pal_n = clr_used or (1 << bits)
        if pal_n > 256:
            return None
    pal_off = hsize
    pal = []
    for i in range(pal_n):
        p = dib[pal_off + i * 4:pal_off + i * 4 + 4]
        if len(p) < 4:
            return None
        pal.append((p[2], p[1], p[0]))
    px_off = pal_off + pal_n * 4
    if bits == 32 and comp == 3:                       # BI_BITFIELDS: the 3 masks sit in the header; assume BGRA
        pass
    row = ((w * bits + 31) // 32) * 4
    xor = dib[px_off:px_off + row * h]
    if len(xor) < row * h:
        return None
    mask_off = px_off + row * h
    mrow = ((w + 31) // 32) * 4
    mask = dib[mask_off:mask_off + mrow * h]
    has_mask = len(mask) >= mrow * h
    out = bytearray(w * h * 4)
    any_alpha = False
    for y in range(h):
        src = (h - 1 - y) * row                          # DIBs are stored bottom-up
        for x in range(w):
            if bits == 32:
                b, g, r, a = xor[src + x * 4:src + x * 4 + 4]
                any_alpha |= a != 0
            elif bits == 24:
                b, g, r = xor[src + x * 3:src + x * 3 + 3]
                a = 255
            else:
                per = 8 // bits
                byte = xor[src + x // per]
                idx = (byte >> (8 - bits * (x % per + 1))) & ((1 << bits) - 1)
                if idx >= len(pal):
                    return None
                r, g, b = pal[idx]
                a = 255
            o = (y * w + x) * 4
            out[o:o + 4] = bytes((r, g, b, a))
    if bits != 32 or not any_alpha:                      # no alpha channel: the AND mask says what is see-through
        for y in range(h):
            for x in range(w):
                if has_mask:
                    m = (mask[(h - 1 - y) * mrow + x // 8] >> (7 - x % 8)) & 1
                    out[(y * w + x) * 4 + 3] = 0 if m else 255
                else:
                    out[(y * w + x) * 4 + 3] = 255
    return _png(w, h, bytes(out))


def icon_from_pe(path: str | os.PathLike) -> bytes | None:
    """PNG bytes of the program's main icon, or None. Never raises."""
    try:
        with open(path, "rb") as f:
            pe = _PE(f)
            groups = pe.type_entries(RT_GROUP_ICON)
            if not groups:
                return None
            for gi in range(min(len(groups), 4)):        # the first group is the exe's icon; later ones are fallbacks
                group = pe.resource(RT_GROUP_ICON, nth=gi)
                pick = _pick_entry(group) if group else None
                if not pick:
                    continue
                data = pe.resource(RT_ICON, rid=pick[0])
                if not data:
                    continue
                if data.startswith(PNG_SIG):
                    if _png_ok(data):
                        return data
                    continue
                png = dib_to_png(data)
                if png:
                    return png
    except (_Bad, OSError, struct.error, ValueError, zlib.error, MemoryError, OverflowError):
        return None
    return None


# --- PNG images inside an ELF binary / AppImage -------------------------------

MAX_ELF_SCAN = 768 * 1024 * 1024       # never read more than this from one program
MAX_ELF_PNGS = 400                     # PNG signatures looked at per program
ELF_MIN_SIDE, ELF_MAX_SIDE = 32, 512   # a taskbar-style icon: smaller are toolbar glyphs, larger are artwork
_CHUNK = 4 * 1024 * 1024


def _png_len_at(f, off: int, limit: int) -> tuple[int, int, int] | None:
    """(length, width, height) of the PNG that starts at `off`, or None. Walks the chunks (bounded), checks every CRC."""
    try:
        f.seek(off)
        head = f.read(8 + 8 + 13 + 4)
        if len(head) < 33 or not head.startswith(PNG_SIG) or head[12:16] != b"IHDR" or head[8:12] != b"\0\0\0\r":
            return None
        w, h, depth, ctype, comp, filt, lace = struct.unpack(">IIBBBBB", head[16:29])
        if not (1 <= w <= 1024 and 1 <= h <= 1024) or comp or filt or lace or ctype not in (0, 2, 3, 4, 6) or depth not in (1, 2, 4, 8, 16):
            return None
        if zlib.crc32(head[12:29]) & 0xFFFFFFFF != struct.unpack(">I", head[29:33])[0]:
            return None
        pos, n_idat, seen_end = 33, 0, False
        for _ in range(512):
            f.seek(off + pos)
            ch = f.read(8)
            if len(ch) < 8:
                return None
            ln = struct.unpack(">I", ch[:4])[0]
            tag = ch[4:8]
            if ln > limit or pos + 12 + ln > limit or not tag.isalpha():
                return None
            body = f.read(ln + 4)
            if len(body) < ln + 4:
                return None
            if zlib.crc32(tag + body[:ln]) & 0xFFFFFFFF != struct.unpack(">I", body[ln:])[0]:
                return None
            pos += 12 + ln
            n_idat += tag == b"IDAT"
            if tag == b"IEND":
                seen_end = True
                break
        return (pos, w, h) if seen_end and n_idat else None
    except (OSError, struct.error):
        return None


def _is_elf(path: str | os.PathLike) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def icon_from_elf(path: str | os.PathLike) -> bytes | None:
    """The best app-icon-like PNG embedded in a Linux program (ELF, which includes AppImages), or None. Never raises.
    Best = the largest nearly-square image between 32 and 512 px; nothing is run, unpacked or decompressed beyond
    checking that the PNG's own data stream is well formed."""
    try:
        size = os.path.getsize(path)
        if size < 64 or size > MAX_ELF_SCAN or not _is_elf(path):
            return None
        found: list[int] = []
        with open(path, "rb") as f:
            pos, tail = 0, b""
            while pos < size and len(found) < MAX_ELF_PNGS:
                f.seek(pos)
                buf = f.read(_CHUNK)
                if not buf:
                    break
                data = tail + buf
                base = pos - len(tail)
                i = data.find(PNG_SIG)
                while i >= 0 and len(found) < MAX_ELF_PNGS:
                    found.append(base + i)
                    i = data.find(PNG_SIG, i + 1)
                tail = data[-(len(PNG_SIG) - 1):]
                pos += len(buf)
            best = None                                   # (score, offset, length)
            for off in found:
                got = _png_len_at(f, off, min(MAX_RES_BYTES, size - off))
                if not got:
                    continue
                ln, w, h = got
                if not (ELF_MIN_SIDE <= w <= ELF_MAX_SIDE and ELF_MIN_SIDE <= h <= ELF_MAX_SIDE):
                    continue
                if max(w, h) > min(w, h) * 5 // 4:       # banners, strips, sprite sheets
                    continue
                score = (min(w, h), -off)                 # biggest first, then the earliest
                if best is None or score > best[0]:
                    best = (score, off, ln)
            if best is None:
                return None
            f.seek(best[1])
            data = f.read(best[2])
        return data if _png_ok(data) else None
    except (OSError, ValueError, MemoryError, OverflowError):
        return None


# --- .desktop files ---------------------------------------------------------

def _desktop_icon_name(path: str | os.PathLike) -> str:
    try:
        if os.path.getsize(path) > 256 * 1024:
            return ""
        in_entry = False
        for ln in Path(path).read_text("utf-8", "replace").splitlines():
            ln = ln.strip()
            if ln.startswith("["):
                in_entry = ln == "[Desktop Entry]"
            elif in_entry and ln.startswith("Icon="):
                return ln[5:].strip()
    except OSError:
        pass
    return ""


def icon_from_desktop(path: str | os.PathLike, root: str | os.PathLike | None = None) -> bytes | None:
    """The icon a .desktop file names (Icon=): a path, or a name looked up under the game's own folder only
    (next to the file, then icons/hicolor-style folders below `root`). Never reads outside those."""
    name = _desktop_icon_name(path)
    if not name:
        return None
    here = Path(path).parent
    root = Path(root) if root else here
    if name.startswith("/"):
        cand = Path(name)
        try:
            cand.resolve().relative_to(root.resolve())     # an absolute path only counts inside the game folder
        except (OSError, ValueError):
            return None
        return load_loose(cand) if cand.is_file() else None
    stem = os.path.splitext(name)[0] if name.lower().endswith((".png", ".ico", ".svg", ".xpm")) else name
    for ext in (".png", ".ico"):
        c = here / (stem + ext)
        if c.is_file() and (d := load_loose(c)):
            return d
    best = None                                            # icons/hicolor/<size>/apps/<name>.png: the biggest
    n = 0
    for dp, dns, fns in os.walk(root):
        depth = len(Path(dp).relative_to(root).parts)
        dns[:] = [d for d in dns if not d.startswith(".")] if depth < 6 else []
        for fn in fns:
            n += 1
            if n > 4000:
                dns[:] = []
                break
            if fn.lower() in (stem.lower() + ".png", stem.lower() + ".ico"):
                full = Path(dp) / fn
                try:
                    sz = full.stat().st_size
                except OSError:
                    continue
                if best is None or sz > best[0]:
                    best = (sz, full)
        if n > 4000:
            break
    return load_loose(best[1]) if best else None


# --- ICO files and other loose icons ---------------------------------------

def icon_from_ico(path: str | os.PathLike) -> bytes | None:
    try:
        if os.path.getsize(path) > 4 * 1024 * 1024:
            return None
        data = Path(path).read_bytes()
        res, typ, count = struct.unpack("<HHH", data[:6])
        if typ != 1 or not 0 < count <= 64:
            return None
        best = None
        for i in range(count):
            w, _h, _cc, _r, _pl, bits, size, off = struct.unpack("<BBBBHHII", data[6 + i * 16:6 + i * 16 + 16])
            key = (min(w or 256, MAX_ICON_SIDE), bits)
            if off + size <= len(data) and (best is None or key > best[0]):
                best = (key, data[off:off + size])
        if not best:
            return None
        img = best[1]
        if img.startswith(PNG_SIG):
            return img if _png_ok(img) else None
        return dib_to_png(img)
    except (OSError, struct.error, ValueError, zlib.error, IndexError):
        return None


def load_loose(path: str | os.PathLike) -> bytes | None:
    """An icon file as PNG bytes: .png is passed through (if sane), .ico is converted."""
    ext = os.path.splitext(str(path))[1].lower()
    try:
        if ext == ".png":
            if os.path.getsize(path) > MAX_RES_BYTES:
                return None
            data = Path(path).read_bytes()
            return data if _png_ok(data) else None
        if ext == ".ico":
            return icon_from_ico(path)
    except OSError:
        return None
    return None


def _is_junk(name: str) -> bool:
    low = name.lower()
    return any(j in low for j in _JUNK)


def _stem(s: str) -> str:
    return "".join(c for c in s.lower() if c.isalnum())


def candidates(game_dir: Path, exe_path: Path | None, game_name: str, native: bool) -> list[Path]:
    """Files to try, best first. The configured program first, then loose icon files near it, then the other
    programs in the same folder (a game whose launcher stub has no icon often has it on the real exe)."""
    out: list[Path] = []
    seen: set[str] = set()

    def add(p: Path):
        k = str(p)
        if k not in seen:
            seen.add(k)
            out.append(p)

    root = game_dir / "game"
    exe_dir = exe_path.parent if exe_path else root
    if exe_path and exe_path.is_file() and not native:
        add(exe_path)
    want = {_stem(game_name), "icon", "gameicon", "logo", "appicon", "game", "favicon"}
    if exe_path:
        want.add(_stem(exe_path.stem))
    for d in dict.fromkeys([exe_dir, root, root / "data", root / "resources", root / "assets"]):
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        loose = [n for n in names if n.lower().endswith((".ico", ".png")) and _stem(os.path.splitext(n)[0]) in want]
        loose.sort(key=lambda n: (not n.lower().endswith(".ico"), n.lower()))
        for n in loose[:4]:
            add(d / n)
        if not native:
            exes = [n for n in names if n.lower().endswith(".exe") and not _is_junk(n)]
            exes.sort(key=lambda n: (_stem(os.path.splitext(n)[0]) not in want, n.lower()))
            for n in exes[:5]:
                add(d / n)
        else:
            for n in [n for n in names if n.lower().endswith(".desktop")][:3]:
                add(d / n)
    if native:
        # the program itself (an ELF or AppImage carries its icon as embedded PNGs), then the other programs next to it
        if exe_path and exe_path.is_file():
            add(exe_path)
        try:
            names = sorted(os.listdir(exe_dir))
        except OSError:
            names = []
        progs = [n for n in names if not _is_junk(n) and not n.lower().endswith((".so", ".png", ".ico", ".desktop", ".txt", ".json", ".dat", ".pak"))
                 and (exe_dir / n).is_file() and os.access(exe_dir / n, os.X_OK)]
        progs.sort(key=lambda n: (_stem(os.path.splitext(n)[0]) not in want, n.lower()))
        for n in progs[:4]:
            add(exe_dir / n)
    return out


def find_icon(game_dir: Path, exe_path: Path | None, game_name: str, native: bool = False) -> tuple[bytes | None, str]:
    """-> (PNG bytes, where it came from) or (None, '')."""
    for p in candidates(game_dir, exe_path, game_name, native)[:16]:
        try:
            if not p.is_file():
                continue
            ext = p.suffix.lower()
            if ext == ".exe":
                data = icon_from_pe(p)
            elif ext == ".desktop":
                data = icon_from_desktop(p, game_dir / "game")
            elif ext in (".png", ".ico"):
                data = load_loose(p)
            else:
                data = icon_from_elf(p) if native else None      # a program: an ELF, an AppImage; scripts have none
        except OSError:
            continue
        if data:
            return data, str(p)
    return None, ""

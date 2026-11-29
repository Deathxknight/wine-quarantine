"""User fonts for wq-ui: drop .ttf / .otf files into ~/.config/wq-ui/fonts/ and pick one in Settings as a
font override for the whole app.

The folder is watched (see ThemeManager), so a font you copy in appears in Settings without a restart, and
a font you delete is unregistered again. Settings > Fonts can also add a font (copies it into the folder) and
remove one (moves it to the desktop trash, or deletes it where there is no trash).

Everything that does not need Qt (checking a file really is a font, reading its family name, building the
stylesheet override) is plain Python so test_fonts.py runs without a display. Qt is only imported when a font
is actually registered with the application.

Order in the stylesheet: base, theme, THIS OVERRIDE, then the user's own CSS file, so custom CSS still wins.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
from dataclasses import dataclass, field
from pathlib import Path

EXTS = (".ttf", ".otf")
MAX_BYTES = 40 * 1024 * 1024          # a CJK family is ~20 MB; anything bigger is not a font you want loaded at startup
SFNT_MAGIC = (b"\x00\x01\x00\x00", b"OTTO", b"true")      # TrueType, CFF/OpenType, old Apple TrueType


# ---------------------------------------------------------------- pure helpers (no Qt)
def looks_like_font(path: Path) -> bool:
    """Extension, size and the sfnt magic number. Cheap, and stops a renamed .zip or .html being handed to Qt."""
    try:
        if path.suffix.lower() not in EXTS or not path.is_file():
            return False
        if not 0 < path.stat().st_size <= MAX_BYTES:
            return False
        with path.open("rb") as f:
            return f.read(4) in SFNT_MAGIC
    except OSError:
        return False


def read_family(path: Path) -> str | None:
    """Family name from the font's own 'name' table (typographic family, else the plain one), or None.
    Only used for display and as a fallback: the name that goes into the stylesheet is the one Qt reports."""
    try:
        data = path.read_bytes()
        n_tables = struct.unpack_from(">H", data, 4)[0]
        name_off = None
        for i in range(min(n_tables, 64)):
            tag, _crc, off, _len = struct.unpack_from(">4sIII", data, 12 + 16 * i)
            if tag == b"name":
                name_off = off
                break
        if name_off is None:
            return None
        _fmt, count, str_off = struct.unpack_from(">HHH", data, name_off)
        best: tuple[int, str] | None = None
        for i in range(min(count, 512)):
            plat, enc, lang, nid, length, off = struct.unpack_from(">6H", data, name_off + 6 + 12 * i)
            if nid not in (1, 16):
                continue
            raw = data[name_off + str_off + off: name_off + str_off + off + length]
            if plat in (0, 3):
                text = raw.decode("utf-16-be", "replace")
            elif plat == 1 and enc == 0:
                text = raw.decode("mac_roman", "replace")
            else:
                continue
            text = text.strip()
            if not text:
                continue
            # prefer typographic family (16), then Windows English, then whatever is first
            score = (2 if nid == 16 else 0) + (1 if plat == 3 and lang == 0x409 else 0)
            if best is None or score > best[0]:
                best = (score, text)
        return best[1] if best else None
    except (OSError, struct.error, IndexError):
        return None


_BAD_FAMILY = re.compile(r'[\x00-\x1f"\\{};]')


def safe_family(name: str) -> str | None:
    """A family name that is safe to put inside font-family: "..." in a stylesheet. Names come from font files, so
    anything that could close the string or the rule is refused rather than escaped."""
    name = (name or "").strip()
    if not name or len(name) > 120 or _BAD_FAMILY.search(name):
        return None
    return name


def override_qss(family: str, available: list[str] | None = None, logs: bool = True) -> str:
    """Stylesheet text that forces `family` everywhere. `available` is the list of installed user families: a
    family that is no longer installed (file deleted) gives no override, so the theme's own font comes back.
    With logs=True the console and alert panes follow too (the stock stylesheet gives those their own font)."""
    fam = safe_family(family)
    if fam is None or (available is not None and fam not in available):
        return ""
    css = f'* {{ font-family: "{fam}"; }}\n'
    if logs:
        css += (f'QPlainTextEdit#console, QPlainTextEdit#alerts {{ font-family: "{fam}"; }}\n'
                f'QTextEdit, QPlainTextEdit {{ font-family: "{fam}"; }}\n')
    return css


def unique_dest(fonts_dir: Path, name: str) -> Path:
    """fonts_dir/name, or name-2, name-3 ... if that is taken. `name` is reduced to a bare file name first."""
    base = Path(os.path.basename(name))
    stem, suf = base.stem or "font", base.suffix.lower()
    cand, n = fonts_dir / f"{stem}{suf}", 2
    while cand.exists():
        cand = fonts_dir / f"{stem}-{n}{suf}"
        n += 1
    return cand


# ---------------------------------------------------------------- Qt side
@dataclass
class FontEntry:
    path: Path
    families: list[str] = field(default_factory=list)     # as Qt reports them; empty = Qt refused the file
    app_id: int = -1                                      # QFontDatabase application font id
    key: tuple = ()                                       # (mtime_ns, size): re-register when the file changes

    @property
    def ok(self) -> bool:
        return self.app_id >= 0 and bool(self.families)

    @property
    def label(self) -> str:
        fam = ", ".join(self.families) if self.families else (read_family(self.path) or "?")
        return f"{fam}   ({self.path.name})" if self.ok else f"{self.path.name}   (could not be loaded)"


class FontManager:
    """Keeps the fonts in `fonts_dir` registered with Qt. Call rescan() whenever the folder may have changed."""

    def __init__(self, fonts_dir: Path):
        self.dir = Path(fonts_dir)
        self.entries: dict[Path, FontEntry] = {}
        try:
            self.dir.mkdir(parents=True, exist_ok=True)       # so there is a folder to drop fonts into and to watch
        except OSError:
            pass

    # -- queries
    def families(self) -> list[str]:
        seen: list[str] = []
        for e in self.sorted_entries():
            if e.ok:
                for f in e.families:
                    if f not in seen and safe_family(f):
                        seen.append(f)
        return sorted(seen, key=str.lower)

    def sorted_entries(self) -> list[FontEntry]:
        return sorted(self.entries.values(), key=lambda e: e.path.name.lower())

    # -- registration
    def rescan(self) -> bool:
        """Register new or changed font files, unregister vanished ones. True if anything changed."""
        from PySide6.QtGui import QFontDatabase
        changed = False
        try:
            on_disk = [p for p in self.dir.iterdir() if p.suffix.lower() in EXTS and p.is_file() and not p.is_symlink()]
        except OSError:
            on_disk = []
        for gone in [p for p in self.entries if p not in on_disk]:
            e = self.entries.pop(gone)
            if e.app_id >= 0:
                QFontDatabase.removeApplicationFont(e.app_id)
            changed = True
        for p in on_disk:
            try:
                st = p.stat()
            except OSError:
                continue
            key = (st.st_mtime_ns, st.st_size)
            old = self.entries.get(p)
            if old is not None and old.key == key:
                continue
            if old is not None and old.app_id >= 0:
                QFontDatabase.removeApplicationFont(old.app_id)
            entry = FontEntry(p, key=key)
            if looks_like_font(p):
                entry.app_id = QFontDatabase.addApplicationFont(str(p))
                if entry.app_id >= 0:
                    entry.families = list(QFontDatabase.applicationFontFamilies(entry.app_id))
            self.entries[p] = entry
            changed = True
        return changed

    # -- the Settings buttons
    def install(self, src: Path) -> tuple[Path | None, str]:
        """Copy a font into the folder. Returns (new path, "") or (None, why not)."""
        src = Path(src)
        if not looks_like_font(src):
            return None, f"{src.name} is not a .ttf or .otf font file (or it is over {MAX_BYTES // 2**20} MB)."
        dest = unique_dest(self.dir, src.name)
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
        except OSError as e:
            return None, f"Could not copy {src.name}: {e}"
        self.rescan()
        entry = self.entries.get(dest)
        if entry is None or not entry.ok:
            try:
                dest.unlink()                                  # Qt could not read it: do not leave a dud behind
            except OSError:
                pass
            self.rescan()
            return None, f"{src.name} looks like a font but Qt could not load it."
        return dest, ""

    def remove(self, path: Path) -> tuple[bool, str]:
        """Remove a font from the folder (to the trash if the desktop has one). Only files inside the fonts folder."""
        path = Path(path)
        try:
            if path.resolve().parent != self.dir.resolve() or not path.is_file():
                return False, "That file is not in the fonts folder."
        except OSError as e:
            return False, str(e)
        trashed = False
        try:
            from PySide6.QtCore import QFile
            trashed = bool(QFile.moveToTrash(str(path)))
        except Exception:                                       # noqa: BLE001  no trash support: fall through to delete
            trashed = False
        if not trashed:
            try:
                path.unlink()
            except OSError as e:
                return False, f"Could not remove {path.name}: {e}"
        self.rescan()
        return True, "moved to the trash" if trashed else "deleted"

"""The game list's look: the icon each game ships with, a roomier row, and the shield as a badge on the icon.

  IconStore     finds a game's icon (wq_gameicons, in a background thread), caches it on disk and in memory,
                and hands out the finished row icon: game tile + posture shield badge in the corner.
  RowDelegate   gives every row the same comfortable height.

Games without a usable icon get a tile with their initial on a colour taken from the name, so the list never
has holes. The disk cache is one small PNG + one .key file per game; the key is the program's path, size and
mtime, so a changed exe is picked up and nothing is read twice (a game that had no icon is looked at again daily).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QGuiApplication, QIcon, QImage, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QStyledItemDelegate

import wq_core as core
import wq_gameicons
import wq_visuals

ICON = 44            # canvas of the row icon, logical px (tile + badge)
TILE = 38            # the game's own picture
BADGE = 20           # shield ring, bottom-right
ROW_H = 58           # row height, logical px (the old rows were ~30)
NONE_TTL = 24 * 3600  # re-look for an icon once a day when the last look found none


def _scale() -> int:
    try:
        return max(1, math.ceil(QGuiApplication.primaryScreen().devicePixelRatio()))
    except Exception:
        return 1


def _hue(name: str) -> int:
    return int(hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:4], 16) % 360


def _initial(name: str) -> str:
    for ch in name:
        if ch.isalnum():
            return ch.upper()
    return "?"


class IconStore(QObject):
    ready = Signal(str)                   # game name: its icon was just found, redraw its row

    def __init__(self, cache_dir: Path, parent=None):
        super().__init__(parent)
        self.dir = Path(cache_dir) / "gameicons"
        self._img: dict[str, tuple[str, QImage | None]] = {}      # game -> (key, picture or None)
        self._queue: dict[str, tuple[str, Path, Path | None, str, bool]] = {}
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._pix: dict[tuple, QIcon] = {}

    # --- keys and cache files ------------------------------------------------
    def _base(self, name: str) -> Path:
        return self.dir / hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:20]

    @staticmethod
    def _stat(p: Path | None) -> str:
        try:
            st = os.stat(p)
            return f"{st.st_size}:{st.st_mtime_ns}"
        except (OSError, TypeError, ValueError):
            return "-"

    def _key(self, g: core.Game, exe: Path | None) -> str:
        return "|".join((str(exe or ""), self._stat(exe), g.runner, "v2"))      # not the folder: a running game writes saves there

    def _exe(self, g: core.Game) -> Path | None:
        if not g.exe_ready:
            return None
        try:
            return core.exe_path(g.path, g.exe)
        except Exception:
            return None

    # --- asking for an icon (main thread, cheap) -------------------------------
    def request(self, g: core.Game) -> None:
        exe = self._exe(g)
        key = self._key(g, exe)
        have = self._img.get(g.name)
        if have and have[0] == key:
            return
        base = self._base(g.name)
        try:
            meta = json.loads(base.with_suffix(".key").read_text())
        except (OSError, ValueError):
            meta = {}
        if isinstance(meta, dict) and meta.get("key") == key:
            if meta.get("has"):
                img = QImage(str(base.with_suffix(".png")))
                if not img.isNull():
                    self._img[g.name] = (key, img)
                    return
            elif time.time() - float(meta.get("t", 0) or 0) < NONE_TTL:
                self._img[g.name] = (key, None)
                return
        with self._lock:
            if g.name in self._queue and self._queue[g.name][0] == key:
                return
            self._queue[g.name] = (key, g.path, exe, g.name, g.runner == "native")
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._run, daemon=True)
                self._worker.start()

    def _run(self) -> None:
        while True:
            with self._lock:
                if not self._queue:
                    self._worker = None
                    return
                name = next(iter(self._queue))
                key, path, exe, gname, native = self._queue.pop(name)
            data, src = None, ""
            try:
                data, src = wq_gameicons.find_icon(path, exe, gname, native)
            except Exception:
                pass
            base = self._base(name)
            try:
                self.dir.mkdir(parents=True, exist_ok=True)
                png = base.with_suffix(".png")
                if data:
                    tmp = png.with_suffix(".tmp")
                    tmp.write_bytes(data)
                    os.replace(tmp, png)
                base.with_suffix(".key").write_text(json.dumps({"key": key, "has": bool(data), "src": src, "t": time.time()}))
            except OSError:
                pass
            self.ready.emit(name)          # the main thread then loads it in _on_ready via picture()

    def picture(self, name: str) -> QImage | None:
        """Main thread: the game's own picture, once the worker has written it.
        The .key file is the truth: when it names a different program than the picture held in memory (the person
        set another executable), the memory copy is replaced, or dropped when the new program has no icon."""
        base = self._base(name)
        try:
            meta = json.loads(base.with_suffix(".key").read_text())
        except (OSError, ValueError):
            meta = None
        if not isinstance(meta, dict):
            have = self._img.get(name)
            return have[1] if have else None
        key = str(meta.get("key", ""))
        have = self._img.get(name)
        if have and have[0] == key:
            return have[1]
        img = None
        if meta.get("has"):
            loaded = QImage(str(base.with_suffix(".png")))
            if not loaded.isNull():
                img = loaded
        self._img[name] = (key, img)
        return img

    def forget(self, name: str) -> None:
        """Drop the cached picture (Remove game)."""
        self._img.pop(name, None)
        base = self._base(name)
        for ext in (".png", ".key", ".tmp"):
            try:
                base.with_suffix(ext).unlink()
            except OSError:
                pass

    # --- drawing ---------------------------------------------------------------
    def row_icon(self, g: core.Game, post, theme) -> QIcon:
        """Game tile with the posture shield as a badge. Cached per look, so refresh_rows stays cheap."""
        img = self._img.get(g.name, (None, None))[1]
        scale = _scale()
        key = (g.name, img.cacheKey() if img is not None else 0, post.score, post.grade, post.status, theme.color("surface").rgba(),
               theme.color("on_surface").rgba(), theme.color("surface_container").rgba(), scale)
        hit = self._pix.get(key)
        if hit is not None:
            return hit
        if len(self._pix) > 200:
            self._pix.clear()
        ic = QIcon(compose(g.name, img, post, theme, scale))
        self._pix[key] = ic
        return ic


def compose(name: str, img: QImage | None, post, theme, scale: int = 2) -> QPixmap:
    pm = QPixmap(ICON * scale, ICON * scale)
    pm.fill(Qt.GlobalColor.transparent)
    pm.setDevicePixelRatio(scale)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    tile = QRectF(0, 0, TILE, TILE)
    if img is not None and not img.isNull():
        plate = theme.color("surface_container")
        p.setPen(QPen(theme.color("outline"), 1))
        p.setBrush(plate)
        p.drawRoundedRect(tile.adjusted(0.5, 0.5, -0.5, -0.5), 9, 9)
        side = TILE - 6
        scaled = img.scaled(int(side * scale), int(side * scale), Qt.AspectRatioMode.KeepAspectRatio,
                            Qt.TransformationMode.SmoothTransformation)
        w, h = scaled.width() / scale, scaled.height() / scale
        p.drawImage(QRectF((TILE - w) / 2, (TILE - h) / 2, w, h), scaled)
    else:                                                     # no icon shipped: initial on a colour from the name
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor.fromHsl(_hue(name), 95, 92))
        p.drawRoundedRect(tile, 9, 9)
        f = QFont(p.font())
        f.setBold(True)
        f.setPixelSize(int(TILE * 0.46))
        p.setFont(f)
        p.setPen(QColor(255, 255, 255, 235))
        wq_visuals._text(p, tile, _initial(name), Qt.AlignmentFlag.AlignCenter)
    # shield badge: a disc in the window colour first, so the ring reads on any icon (the part outside the canvas is clipped)
    b = QRectF(ICON - BADGE, ICON - BADGE, BADGE, BADGE)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(theme.color("surface"))
    p.drawEllipse(b.adjusted(-2, -2, 2, 2))
    badge = wq_visuals.shield_pixmap(post.score, post.grade, theme.color(wq_visuals.TOKEN[post.status]),
                                     theme.color("on_surface"), theme.color("outline"), BADGE, scale)
    p.drawPixmap(int(b.x()), int(b.y()), badge)
    p.end()
    return pm


class RowDelegate(QStyledItemDelegate):
    """Same stock painting, taller rows."""

    def sizeHint(self, option, index):  # noqa: N802  (Qt override)
        s = super().sizeHint(option, index)
        return QSize(s.width(), max(s.height(), ROW_H))

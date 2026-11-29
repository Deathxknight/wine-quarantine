"""Small helpers shared by make_minecraft_assets.py. Needs Pillow."""
from __future__ import annotations

from PIL import Image

OUT_DIR_NAME = "theme_assets"


def rgba(h: str, a: int = 255) -> tuple[int, int, int, int]:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), a


def mix(c1, c2, t: float):
    """Linear blend of two RGBA tuples."""
    return tuple(int(round(a + (b - a) * t)) for a, b in zip(c1, c2))


def smoothstep(e0: float, e1: float, x: float) -> float:
    if e1 == e0:
        return 1.0 if x >= e1 else 0.0
    t = max(0.0, min(1.0, (x - e0) / (e1 - e0)))
    return t * t * (3 - 2 * t)


def nine_slice(img: Image.Image, slice_px: tuple[int, int, int, int], size: tuple[int, int]) -> Image.Image:
    """Stretch `img` to `size` the way QSS border-image does (slice = top right bottom left, 'stretch').
    Used by the --preview sheets so the frames can be checked for seams without Qt."""
    t, r, b, l = slice_px
    w, h = img.size
    W, H = size
    out = Image.new("RGBA", size, (0, 0, 0, 0))
    xs_src = [0, l, w - r, w]
    ys_src = [0, t, h - b, h]
    xs_dst = [0, l, W - r, W]
    ys_dst = [0, t, H - b, H]
    for j in range(3):
        for i in range(3):
            sw, sh = xs_src[i + 1] - xs_src[i], ys_src[j + 1] - ys_src[j]
            dw, dh = xs_dst[i + 1] - xs_dst[i], ys_dst[j + 1] - ys_dst[j]
            if sw <= 0 or sh <= 0 or dw <= 0 or dh <= 0:
                continue
            piece = img.crop((xs_src[i], ys_src[j], xs_src[i + 1], ys_src[j + 1]))
            if (dw, dh) != (sw, sh):
                piece = piece.resize((dw, dh), Image.NEAREST)
            out.alpha_composite(piece, (xs_dst[i], ys_dst[j]))
    return out

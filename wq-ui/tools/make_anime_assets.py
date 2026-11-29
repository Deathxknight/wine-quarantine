#!/usr/bin/env python3
"""Draw the art for the built-in "Anime" theme into ../theme_assets/ (files named anime_*.png).

    python3 tools/make_anime_assets.py [--preview /tmp/anime_preview.png]

Original illustration generated from code (seeded, so re-running gives the same files): a moonlit
shrine scene (moon with halo rings, layered ridges, a pagoda, a torii standing in still water with its
reflection, drifting petals), a blossoming branch with soft out-of-focus petals, glossy glass-like
nine-slice frames, and checkboxes. It is not copied from, or traced over, any anime, game or artist.

    anime_horizon.png   1280x600, drawn anchored bottom-right behind the window (fades out at its top and left)
    anime_branch.png     760x470, drawn anchored top-right on the central widget (fades out at its left and bottom)
    anime_*.png frames   nine-slice, used with border-image (see _ANIME_QSS in wq_themes.py)

Palette: sakura pink #ff9ecf, sky blue #8fd3ff, lavender #c4b0ff on night-sky indigo #1b1a2e.
Needs Pillow and numpy.
"""
from __future__ import annotations

import math
import random
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageChops, ImageDraw, ImageFilter

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _art import nine_slice, rgba, smoothstep  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "theme_assets"
LAN = Image.LANCZOS

PINK, SKY, LAV = "#ff9ecf", "#8fd3ff", "#c4b0ff"


# ------------------------------------------------------------------ small drawing kit
def layer(size):
    return Image.new("RGBA", size, (0, 0, 0, 0))


def comp(base: Image.Image, lay: Image.Image, opacity: float = 1.0, blur: float = 0.0) -> None:
    if blur:
        lay = lay.filter(ImageFilter.GaussianBlur(blur))
    if opacity < 1.0:
        lay = lay.copy()
        lay.putalpha(lay.getchannel("A").point(lambda v: int(v * opacity)))
    base.alpha_composite(lay)


def vgrad(w, h, stops):
    """Vertical gradient, stops = [(pos 0..1, (r,g,b,a)), ...]."""
    ys = np.linspace(0, 1, h)
    cols = np.stack([np.interp(ys, [p for p, _ in stops], [c[i] for _, c in stops]) for i in range(4)], axis=1)
    return Image.fromarray(np.repeat(cols[:, None, :], w, axis=1).astype(np.uint8), "RGBA")


def rgrad(size, stops, cx=None, cy=None, radius=None):
    """Radial gradient; stops = [(0..1 of radius, (r,g,b,a)), ...]; beyond 1 stays at the last stop."""
    w, h = size
    cx = w / 2 if cx is None else cx
    cy = h / 2 if cy is None else cy
    radius = min(w, h) / 2 if radius is None else radius
    yy, xx = np.mgrid[0:h, 0:w]
    d = np.sqrt((xx - cx) ** 2 + (yy - cy) ** 2) / radius
    pos = [p for p, _ in stops]
    arr = np.stack([np.interp(d, pos, [c[i] for _, c in stops]) for i in range(4)], axis=-1)
    return Image.fromarray(arr.astype(np.uint8), "RGBA")


def mul_alpha(img: Image.Image, mask_l: Image.Image) -> Image.Image:
    img = img.copy()
    img.putalpha(ImageChops.multiply(img.getchannel("A"), mask_l))
    return img


def edge_fade(size, left=0.0, top=0.0, right=0.0, bottom=0.0) -> Image.Image:
    """L mask that ramps 0 -> 255 over the given fractions from each edge (0 = no fade on that edge)."""
    w, h = size
    xs = np.linspace(0, 1, w)[None, :]
    ys = np.linspace(0, 1, h)[:, None]

    def ramp(t, frac):
        if frac <= 0:
            return np.ones_like(t)
        x = np.clip(t / frac, 0, 1)
        return x * x * (3 - 2 * x)

    m = ramp(xs, left) * ramp(1 - xs, right) * ramp(ys, top) * ramp(1 - ys, bottom)
    return Image.fromarray((m * 255).astype(np.uint8), "L")


# ------------------------------------------------------------------ petals and blossoms
def blossom(radius: int, rnd: random.Random, hue: float = 0.0) -> Image.Image:
    """One five-petal blossom, drawn 4x and scaled down. Returns an RGBA image (2r+6 square)."""
    ss = 4
    size = (radius * 2 + 6) * ss
    c = size // 2
    mask = Image.new("L", (size, size), 0)
    md = ImageDraw.Draw(mask)
    R = radius * ss
    rot = rnd.uniform(0, 72)
    for k in range(5):
        a = math.radians(rot + k * 72)
        # petal = ellipse out from the centre with a notch in its tip
        pl = Image.new("L", (size, size), 0)
        pd = ImageDraw.Draw(pl)
        pd.ellipse([c - R * 0.50, c - R * 1.00, c + R * 0.50, c + R * 0.02], fill=255)
        pd.polygon([(c - R * 0.10, c - R * 1.03), (c + R * 0.10, c - R * 1.03), (c, c - R * 0.80)], fill=0)
        pl = pl.rotate(-math.degrees(a), center=(c, c), resample=Image.BICUBIC)
        mask = ImageChops.lighter(mask, pl)
    # colour: deep pink in the throat, pale at the rim
    tint = hue
    grad = rgrad((size, size), [(0, rgba("#ff5f9e")), (0.35, rgba("#ff8dbb")), (0.75, rgba("#ffc4dc")),
                                (1.0, rgba("#fff0f6"))], radius=R)
    if tint:
        arr = np.asarray(grad).astype(float)
        arr[..., 2] = np.clip(arr[..., 2] + tint * 30, 0, 255)
        grad = Image.fromarray(arr.astype(np.uint8), "RGBA")
    img = grad.copy()
    img.putalpha(mask)
    # veins
    vd = ImageDraw.Draw(img, "RGBA")
    for k in range(5):
        a = math.radians(rot + k * 72)
        vd.line([(c, c), (c + math.sin(a) * R * 0.62, c - math.cos(a) * R * 0.62)], fill=(255, 95, 158, 90), width=max(1, ss // 2))
    # stamens
    for k in range(9):
        a = math.radians(rot + k * 40 + rnd.uniform(-8, 8))
        L = R * rnd.uniform(0.28, 0.42)
        x2, y2 = c + math.sin(a) * L, c - math.cos(a) * L
        vd.line([(c, c), (x2, y2)], fill=(255, 120, 168, 230), width=ss)
        vd.ellipse([x2 - ss * 1.2, y2 - ss * 1.2, x2 + ss * 1.2, y2 + ss * 1.2], fill=(255, 224, 140, 255))
    vd.ellipse([c - ss * 2, c - ss * 2, c + ss * 2, c + ss * 2], fill=(255, 226, 150, 255))
    return img.resize((size // ss, size // ss), LAN)


def petal(length: int, rnd: random.Random) -> Image.Image:
    """A single loose petal (a notched teardrop)."""
    ss = 4
    w, h = int(length * 0.62) * ss, length * ss
    m = Image.new("L", (w, h), 0)
    d = ImageDraw.Draw(m)
    d.ellipse([0, 0, w - 1, h * 0.92], fill=255)
    d.polygon([(w * 0.42, 0), (w * 0.58, 0), (w * 0.5, h * 0.14)], fill=0)
    g = vgrad(w, h, [(0, rgba("#fff0f6")), (0.6, rgba("#ffb6d3")), (1, rgba("#ff7fb0"))])
    g.putalpha(m)
    return g.resize((w // ss, h // ss), LAN)


def scatter_petals(canvas: Image.Image, n: int, rnd: random.Random, region, sizes=(7, 15), blur_chance=0.25,
                   alpha=(150, 235)) -> None:
    x0, y0, x1, y1 = region
    for _ in range(n):
        L = rnd.randint(*sizes)
        p = petal(L, rnd).rotate(rnd.uniform(0, 360), expand=True, resample=Image.BICUBIC)
        a = rnd.randint(*alpha)
        p.putalpha(p.getchannel("A").point(lambda v, a=a: int(v * a / 255)))
        if rnd.random() < blur_chance:
            p = p.filter(ImageFilter.GaussianBlur(rnd.uniform(0.8, 2.2)))
        canvas.alpha_composite(p, (rnd.randint(x0, x1), rnd.randint(y0, y1)))


# ------------------------------------------------------------------ the horizon scene
def sparkle(d: ImageDraw.ImageDraw, x, y, r, col):
    """Four-point star."""
    pts = [(x, y - r), (x + r * 0.16, y - r * 0.16), (x + r, y), (x + r * 0.16, y + r * 0.16),
           (x, y + r), (x - r * 0.16, y + r * 0.16), (x - r, y), (x - r * 0.16, y - r * 0.16)]
    d.polygon(pts, fill=col)


def ridge_poly(W, H, base, parts, rnd, step=6):
    pts = []
    phases = [rnd.uniform(0, 6.28) for _ in parts]
    for x in range(0, W + step, step):
        y = base + sum(a * math.sin(2 * math.pi * k * x / W + ph) for (a, k), ph in zip(parts, phases))
        pts.append((x, y))
    return [(0, H)] + pts + [(W, H)], pts


def pagoda(d: ImageDraw.ImageDraw, cx, by, s, col, lamp):
    y = by
    d.rectangle([cx - 46 * s, y - 9 * s, cx + 46 * s, y], fill=col)
    y -= 9 * s
    w = 62 * s
    for i in range(4):
        bw = w * 0.60
        top = y - 22 * s
        d.rectangle([cx - bw / 2, top, cx + bw / 2, y], fill=col)
        if i < 3:
            d.rectangle([cx - bw * 0.12, top + 6 * s, cx + bw * 0.12, top + 15 * s], fill=lamp)
        ry = top
        d.polygon([(cx - w * 0.64, ry + 1 * s), (cx - w * 0.50, ry + 8 * s), (cx + w * 0.50, ry + 8 * s),
                   (cx + w * 0.64, ry + 1 * s), (cx + w * 0.28, ry - 7 * s), (cx - w * 0.28, ry - 7 * s)], fill=col)
        y = ry - 7 * s
        w *= 0.78
    d.rectangle([cx - 1.6 * s, y - 34 * s, cx + 1.6 * s, y], fill=col)
    for k in range(5):
        d.rectangle([cx - (7 - k) * 0.8 * s, y - (10 + k * 5) * s, cx + (7 - k) * 0.8 * s, y - (8 + k * 5) * s], fill=col)


def torii(size, cx, by, wd, ht, body, rim):
    """Returns (body layer, rim-light layer) for a torii gate standing at (cx, by)."""
    lay_b, lay_r = layer(size), layer(size)
    d, r = ImageDraw.Draw(lay_b), ImageDraw.Draw(lay_r)
    px = wd * 0.34
    pw0, pw1 = wd * 0.080, wd * 0.064
    ytop = by - ht * 0.84
    for sgn in (-1, 1):
        x = cx + sgn * px
        d.polygon([(x - pw0 / 2, by), (x - pw1 / 2, ytop), (x + pw1 / 2, ytop), (x + pw0 / 2, by)], fill=body)
        d.rectangle([x - pw0 * 0.72, by - ht * 0.05, x + pw0 * 0.72, by], fill=body)      # plinth
        r.line([(x - pw0 / 2 + 1, by - ht * 0.05), (x - pw1 / 2 + 1, ytop)], fill=rim, width=3)
    d.rectangle([cx - wd * 0.44, by - ht * 0.64, cx + wd * 0.44, by - ht * 0.64 + ht * 0.045], fill=body)   # nuki
    d.rectangle([cx - wd * 0.50, ytop - ht * 0.015, cx + wd * 0.50, ytop + ht * 0.04], fill=body)           # shimaki
    top, bot = [], []
    for i in range(41):
        t = -1 + i * 0.05
        x = cx + t * wd * 0.64
        up = ht * 0.115 * abs(t) ** 2.3
        top.append((x, ytop - ht * 0.015 - up))
        bot.append((x, ytop - ht * 0.015 - up + ht * 0.088 * (1 - 0.3 * abs(t) ** 3)))
    d.polygon(top + bot[::-1], fill=body)                                                                   # kasagi
    r.line(top[2:-2], fill=rim, width=3)
    return lay_b, lay_r


def horizon() -> Image.Image:
    W, H, SS = 1280, 600, 2
    rnd = random.Random(2026)
    ww, hh = W * SS, H * SS
    img = layer((ww, hh))

    # dusk glow rising from the water line, fading to nothing towards the top
    img.alpha_composite(vgrad(ww, hh, [(0.0, (0, 0, 0, 0)), (0.30, (92, 80, 190, 0)), (0.55, (150, 100, 205, 62)),
                                       (0.72, (255, 158, 207, 118)), (1.0, (255, 190, 220, 150))]))
    # stars: soft dots plus four-point sparkles, thicker towards the top right
    st, glow = layer((ww, hh)), layer((ww, hh))
    sd, gd = ImageDraw.Draw(st), ImageDraw.Draw(glow)
    for _ in range(170):
        x = int(ww * (1 - rnd.random() ** 1.6)); y = int(rnd.random() ** 1.5 * hh * 0.62)
        r = rnd.choice([1.6, 2.2, 2.8, 3.6])
        col = rnd.choice([(255, 255, 255, 225), (205, 225, 255, 210), (255, 214, 235, 215)])
        sd.ellipse([x - r, y - r, x + r, y + r], fill=col)
    for _ in range(26):
        x = int(ww * (1 - rnd.random() ** 1.4)); y = int(rnd.random() * hh * 0.55)
        r = rnd.choice([10, 14, 18, 26])
        col = rnd.choice([(255, 255, 255, 240), (190, 225, 255, 235), (255, 200, 232, 235)])
        sparkle(sd, x, y, r, col); sparkle(gd, x, y, r * 1.3, col)
    comp(img, glow, 0.55, blur=7)
    comp(img, st)

    # the moon: halo rings, glow, disc with faint maria
    mx, my, mr = 1900, 470, 235
    comp(img, rgrad((ww, hh), [(0, (255, 214, 238, 150)), (0.55, (255, 170, 220, 60)), (1, (255, 158, 207, 0))],
                    cx=mx, cy=my, radius=mr * 3.0))
    ring = layer((ww, hh)); rd = ImageDraw.Draw(ring)
    for rr, wd_, a in ((mr * 1.38, 4, 110), (mr * 1.78, 3, 70), (mr * 2.35, 2, 40)):
        rd.ellipse([mx - rr, my - rr, mx + rr, my + rr], outline=(255, 190, 225, a), width=wd_)
    comp(img, ring, 1.0, blur=1.4)
    disc = rgrad((mr * 2 + 8, mr * 2 + 8), [(0, rgba("#fffafc")), (0.7, rgba("#ffeaf4")), (1.0, rgba("#ffc9e3"))],
                 radius=mr * 1.05)
    dm = Image.new("L", disc.size, 0); ImageDraw.Draw(dm).ellipse([4, 4, mr * 2 + 3, mr * 2 + 3], fill=255)
    disc.putalpha(dm.filter(ImageFilter.GaussianBlur(1.2)))
    maria = layer(disc.size); md = ImageDraw.Draw(maria)
    for (ox, oy, rx, ry) in ((-0.30, -0.18, 0.28, 0.20), (0.18, 0.10, 0.34, 0.26), (-0.08, 0.38, 0.20, 0.14), (0.38, -0.30, 0.14, 0.10)):
        cx_, cy_ = mr + 4 + ox * mr, mr + 4 + oy * mr
        md.ellipse([cx_ - rx * mr, cy_ - ry * mr, cx_ + rx * mr, cy_ + ry * mr], fill=(238, 190, 214, 120))
    maria = mul_alpha(maria, dm)
    comp(disc, maria, 1.0, blur=10)
    img.alpha_composite(disc, (mx - mr - 4, my - mr - 4))

    # thin cloud streaks crossing the moon
    cl = layer((ww, hh)); cd = ImageDraw.Draw(cl)
    for (cx_, cy_, rx, ry, a) in ((mx - 120, my + 120, 520, 20, 140), (mx + 160, my + 70, 420, 14, 120),
                                  (mx - 520, my + 190, 460, 18, 110), (mx + 40, my - 150, 340, 12, 80),
                                  (mx - 700, my - 60, 380, 12, 70)):
        cd.ellipse([cx_ - rx, cy_ - ry, cx_ + rx, cy_ + ry], fill=(120, 108, 205, a))
    comp(img, cl, 1.0, blur=11)
    rim = layer((ww, hh)); rmd = ImageDraw.Draw(rim)
    for (cx_, cy_, rx, ry) in ((mx - 120, my + 120 - 16, 500, 8), (mx + 160, my + 70 - 12, 400, 6)):
        rmd.ellipse([cx_ - rx, cy_ - ry, cx_ + rx, cy_ + ry], fill=(255, 190, 225, 90))
    comp(img, rim, 1.0, blur=5)

    # ridges, far to near, with a pink crest light on the side facing the moon
    wl = int(hh * 0.735)                               # water line
    for base, parts, col, crest in ((0.56, [(26, 2), (14, 5), (6, 11)], (74, 66, 142, 205), 70),
                                    (0.635, [(22, 3), (11, 7), (5, 15)], (52, 46, 112, 235), 90),
                                    (0.70, [(14, 4), (8, 9), (4, 19)], (36, 31, 84, 250), 110)):
        poly, pts = ridge_poly(ww, hh, hh * base, parts, rnd, step=8)
        lay = layer((ww, hh)); ImageDraw.Draw(lay).polygon(poly, fill=col)
        img.alpha_composite(lay)
        cr = layer((ww, hh)); ImageDraw.Draw(cr).line(pts, fill=(255, 170, 215, crest), width=3)
        comp(img, cr, 1.0, blur=1.1)
    # mist between ridges and water
    img.alpha_composite(vgrad(ww, hh, [(0, (0, 0, 0, 0)), (0.60, (0, 0, 0, 0)), (0.735, (190, 170, 235, 70)), (0.745, (0, 0, 0, 0)), (1, (0, 0, 0, 0))]))

    # pagoda on the mid ridge
    pg = layer((ww, hh)); pd = ImageDraw.Draw(pg)
    pagoda(pd, 1420, int(hh * 0.700), 3.0, (30, 26, 70, 255), (255, 217, 142, 255))
    img.alpha_composite(pg)
    lamps = layer((ww, hh)); ld = ImageDraw.Draw(lamps)
    for _ in range(26):                                # tiny lit windows on the far shore
        x = rnd.randint(int(ww * 0.28), int(ww * 0.95)); y = int(hh * 0.715) - rnd.randint(0, 8)
        ld.rectangle([x, y, x + 5, y + 5], fill=(255, 217, 142, 235))
    comp(img, lamps, 1.0, blur=0)
    comp(img, lamps, 0.7, blur=9)

    # still water: gradient, moon glints, torii reflection, ripples
    water = vgrad(ww, hh - wl, [(0, (62, 52, 130, 245)), (0.5, (35, 30, 84, 250)), (1, (24, 21, 62, 255))])
    img.alpha_composite(water, (0, wl))
    gl = layer((ww, hh)); gd2 = ImageDraw.Draw(gl)
    for i, y in enumerate(range(wl + 10, hh - 8, 9)):
        t = i / 22
        wdt = 110 * (1 - t * 0.55) + rnd.uniform(-20, 26)
        xj = mx + rnd.uniform(-34, 34) * (1 + t)
        gd2.rounded_rectangle([xj - wdt, y, xj + wdt, y + 3], radius=2, fill=(255, 210, 235, int(210 * (1 - t * 0.8))))
    comp(img, gl, 1.0, blur=1.6)

    tx, tb, twd, tht = 2290, hh - 120, 300, 340
    body, rimc = (66, 22, 70, 255), (255, 128, 176, 150)
    tb_l, tr_l = torii((ww, hh), tx, tb, twd, tht, body, rimc)
    refl = tb_l.transpose(Image.FLIP_TOP_BOTTOM)
    refl = refl.transform(refl.size, Image.AFFINE, (1, 0, 0, 0, 1, -(hh - 2 * tb)), resample=Image.BICUBIC)
    below = Image.new("L", (ww, hh), 0); ImageDraw.Draw(below).rectangle([0, tb, ww, hh], fill=255)
    refl = mul_alpha(refl, below)
    stripes = Image.new("L", (ww, hh), 255); sd2 = ImageDraw.Draw(stripes)
    for y in range(tb, hh, 12):
        sd2.rectangle([0, y, ww, y + 3 + (y - tb) // 30], fill=70)
    refl = mul_alpha(refl, stripes)
    comp(img, refl, 0.5, blur=2.2)
    img.alpha_composite(tb_l)
    comp(img, tr_l, 1.0, blur=0.8)
    # ripple rings around the plinths
    rp = layer((ww, hh)); rpd = ImageDraw.Draw(rp)
    for sgn in (-1, 1):
        x = tx + sgn * twd * 0.34
        for k, (rx, ry, a) in enumerate(((46, 8, 130), (78, 13, 80), (112, 18, 42))):
            rpd.ellipse([x - rx, tb - ry / 2, x + rx, tb + ry / 2], outline=(255, 200, 230, a), width=3)
    comp(img, rp, 1.0, blur=0.9)

    scatter_petals(img, 46, rnd, (int(ww * 0.12), int(hh * 0.05), ww - 60, hh - 60), sizes=(14, 30), alpha=(150, 240))
    # floating petals on the water
    for _ in range(22):
        p = petal(rnd.randint(12, 22), rnd).resize((rnd.randint(18, 34), rnd.randint(8, 13)), LAN)
        p.putalpha(p.getchannel("A").point(lambda v: int(v * 0.8)))
        img.alpha_composite(p, (rnd.randint(int(ww * 0.25), ww - 60), rnd.randint(wl + 20, hh - 20)))

    out = img.resize((W, H), LAN)
    out = mul_alpha(out, edge_fade((W, H), left=0.42, top=0.26))
    out.save(OUT / "anime_horizon.png", optimize=True)
    return out


# ------------------------------------------------------------------ the blossoming branch
def branch() -> Image.Image:
    W, H, SS = 760, 470, 2
    rnd = random.Random(8)
    ww, hh = W * SS, H * SS
    img = layer((ww, hh))

    # soft out-of-focus blossoms and bokeh behind everything
    bk = layer((ww, hh)); bd = ImageDraw.Draw(bk)
    for _ in range(14):
        x, y, r = rnd.randint(ww // 3, ww), rnd.randint(0, hh // 2), rnd.randint(40, 110)
        bd.ellipse([x - r, y - r, x + r, y + r], fill=rnd.choice([(255, 182, 217, 40), (196, 176, 255, 34), (143, 211, 255, 26)]))
    comp(img, bk, 1.0, blur=10)

    # the branch: a tapering main limb from the top right corner and three twigs
    def limb(pts, w0, w1, col):
        lay = layer((ww, hh)); d = ImageDraw.Draw(lay)
        n = len(pts) - 1
        for i in range(n):
            (x0, y0), (x1, y1) = pts[i], pts[i + 1]
            for s in range(12):
                t = s / 12
                x, y = x0 + (x1 - x0) * t, y0 + (y1 - y0) * t
                w = (w0 + (w1 - w0) * ((i + t) / n)) / 2
                d.ellipse([x - w, y - w, x + w, y + w], fill=col)
        return lay

    def bez(p0, p1, p2, n=34):
        return [((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
                 (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1]) for t in (i / n for i in range(n + 1))]

    main = bez((ww + 40, 60), (ww * 0.66, 120), (ww * 0.40, hh * 0.58))
    twigs = [bez(main[10], (ww * 0.70, hh * 0.52), (ww * 0.62, hh * 0.80), 24),
             bez(main[18], (ww * 0.50, hh * 0.28), (ww * 0.36, hh * 0.20), 24),
             bez(main[26], (ww * 0.40, hh * 0.80), (ww * 0.30, hh * 0.93), 20),
             bez(main[4], (ww * 0.86, hh * 0.22), (ww * 0.74, hh * 0.04), 18)]
    bark = (44, 31, 66, 255)
    img.alpha_composite(limb(main, 40, 9, bark))
    for tw in twigs:
        img.alpha_composite(limb(tw, 14, 3.5, bark))
    lit = layer((ww, hh)); ld = ImageDraw.Draw(lit)
    for pts in [main] + twigs:                                    # moonlit rim along the upper edge
        ld.line([(x, y - 5) for x, y in pts], fill=(255, 160, 205, 120), width=4)
    comp(img, lit, 1.0, blur=1.4)

    # blossoms: clusters along the limbs, sizes varying, a few blurred towards the viewer
    spots = []
    for pts, density in [(main, 1.0)] + [(t, 1.4) for t in twigs]:
        for i in range(2, len(pts), 2):
            if rnd.random() < 0.9 * density:
                x, y = pts[i]
                spots.append((x + rnd.uniform(-34, 34), y + rnd.uniform(-34, 34)))
    rnd.shuffle(spots)
    for (x, y) in spots:
        r = rnd.choice([13, 16, 19, 22, 26, 32])
        b = blossom(r, rnd, hue=rnd.uniform(-0.3, 0.6))
        if rnd.random() < 0.18:
            b = b.filter(ImageFilter.GaussianBlur(rnd.uniform(2.0, 3.6)))
            b.putalpha(b.getchannel("A").point(lambda v: int(v * 0.85)))
        img.alpha_composite(b, (int(x - b.width / 2), int(y - b.height / 2)))
    for pts in twigs:                                             # buds at the twig tips
        x, y = pts[-1]
        for k in range(3):
            bx, by = x + rnd.uniform(-12, 12), y + rnd.uniform(-12, 12)
            bud = layer((40, 40)); ImageDraw.Draw(bud).ellipse([14, 8, 26, 32], fill=(255, 128, 176, 255))
            img.alpha_composite(bud.rotate(rnd.uniform(-40, 40), resample=Image.BICUBIC), (int(bx - 20), int(by - 20)))
    # a couple of big blurred foreground blossoms
    for (fx, fy, fr) in ((ww * 0.90, hh * 0.28, 74), (ww * 0.58, hh * 0.12, 58)):
        b = blossom(fr, rnd, hue=0.3).filter(ImageFilter.GaussianBlur(7))
        b.putalpha(b.getchannel("A").point(lambda v: int(v * 0.55)))
        img.alpha_composite(b, (int(fx - b.width / 2), int(fy - b.height / 2)))

    scatter_petals(img, 34, rnd, (int(ww * 0.10), int(hh * 0.14), int(ww * 0.92), hh - 80), sizes=(14, 30), blur_chance=0.3)

    out = img.resize((W, H), LAN)
    out = mul_alpha(out, edge_fade((W, H), left=0.38, bottom=0.34))
    out.save(OUT / "anime_branch.png", optimize=True)
    return out


# ------------------------------------------------------------------ nine-slice glass frames
def glass(name, *, w=22, h=22, r=6.5, top, bot, stroke_a, stroke_b, gloss=0.15, inner_glow=None,
          round_top_only=False, sw=1.4, sparkle_corner=None):
    """Rounded, glossy, slightly see-through frame, drawn 8x and scaled down so the edges are smooth."""
    ss = 8
    W, H = w * ss, h * ss
    extra = int((r + 4) * ss) if round_top_only else 0                        # draw taller, crop the rounded bottom away
    HH = H + extra
    pad = ss * 0.6
    box = [pad, pad, W - 1 - pad, HH - 1 - pad]
    m = Image.new("L", (W, HH), 0)
    ImageDraw.Draw(m).rounded_rectangle(box, radius=r * ss, fill=255)
    fill = vgrad(W, HH, [(0, top), (1, bot)])
    body = mul_alpha(fill, m)
    # stroke ring
    inner = Image.new("L", (W, HH), 0)
    ImageDraw.Draw(inner).rounded_rectangle([box[0] + sw * ss, box[1] + sw * ss, box[2] - sw * ss, box[3] - sw * ss],
                                            radius=max(1, (r - sw) * ss), fill=255)
    ring = ImageChops.subtract(m, inner)
    stroke = mul_alpha(vgrad(W, HH, [(0, stroke_a), (1, stroke_b)]), ring)
    body.alpha_composite(stroke)
    if gloss:
        gm = Image.new("L", (W, HH), 0)
        ImageDraw.Draw(gm).rounded_rectangle([box[0] + sw * ss * 1.4, box[1] + sw * ss * 1.4, box[2] - sw * ss * 1.4,
                                              box[1] + (HH - 2 * pad) * 0.5], radius=(r - 1.5) * ss, fill=255)
        g = vgrad(W, HH, [(0, (255, 255, 255, int(255 * gloss))), (0.5, (255, 255, 255, int(255 * gloss * 0.25))), (1, (255, 255, 255, 0))])
        body.alpha_composite(mul_alpha(g, gm))
    if inner_glow:
        gl = Image.new("L", (W, HH), 0)
        ImageDraw.Draw(gl).rounded_rectangle([box[0] + sw * ss * 1.2, box[1] + sw * ss * 1.2, box[2] - sw * ss * 1.2,
                                              box[3] - sw * ss * 1.2], radius=(r - 1) * ss, outline=255, width=int(ss * 1.4))
        gl = gl.filter(ImageFilter.GaussianBlur(ss * 0.9))
        gcol = Image.new("RGBA", (W, HH), inner_glow)
        body.alpha_composite(mul_alpha(gcol, ImageChops.multiply(gl, m)))
    if sparkle_corner:
        sd = ImageDraw.Draw(body)
        sparkle(sd, W - ss * 5.2, ss * 5.2, ss * 2.8, sparkle_corner)
    if round_top_only:
        body = body.crop((0, 0, W, H))
    out = body.resize((w, h), LAN)
    out.save(OUT / f"{name}.png", optimize=True)
    return out


def check(name, *, edge, top, bot, tick=None, dash=None, glow=None):
    ss, n = 10, 16
    S = n * ss
    m = Image.new("L", (S, S), 0)
    ImageDraw.Draw(m).rounded_rectangle([ss * 0.8, ss * 0.8, S - ss * 0.8, S - ss * 0.8], radius=ss * 4, fill=255)
    body = mul_alpha(vgrad(S, S, [(0, top), (1, bot)]), m)
    inner = Image.new("L", (S, S), 0)
    ImageDraw.Draw(inner).rounded_rectangle([ss * 2.0, ss * 2.0, S - ss * 2.0, S - ss * 2.0], radius=ss * 3, fill=255)
    body.alpha_composite(mul_alpha(Image.new("RGBA", (S, S), edge), ImageChops.subtract(m, inner)))
    d = ImageDraw.Draw(body)
    if tick:
        pts = [(S * 0.25, S * 0.53), (S * 0.43, S * 0.70), (S * 0.76, S * 0.31)]
        if glow:
            gl = layer((S, S)); ImageDraw.Draw(gl).line(pts, fill=glow, width=int(ss * 3.2), joint="curve")
            body.alpha_composite(gl.filter(ImageFilter.GaussianBlur(ss * 1.2)))
        d.line(pts, fill=tick, width=int(ss * 2.1), joint="curve")
        for (x, y) in (pts[0], pts[1], pts[2]):
            d.ellipse([x - ss * 1.05, y - ss * 1.05, x + ss * 1.05, y + ss * 1.05], fill=tick)
    if dash:
        d.rounded_rectangle([S * 0.28, S * 0.45, S * 0.72, S * 0.57], radius=ss * 0.6, fill=dash)
    out = body.resize((n, n), LAN)
    out.save(OUT / f"{name}.png", optimize=True)
    return out


# ------------------------------------------------------------------ build everything
def main() -> int:
    OUT.mkdir(exist_ok=True)
    made: dict[str, Image.Image] = {}
    t = lambda h, a=255: rgba(h, a)          # noqa: E731

    # buttons (22px frame, 7px slice)
    made["anime_button"] = glass("anime_button", top=t("#3a3768", 238), bot=t("#27244a", 244), stroke_a=t("#a99bf0"), stroke_b=t("#6a63b5"), gloss=0.16)
    made["anime_button_hover"] = glass("anime_button_hover", top=t("#46427c", 242), bot=t("#2d2a56", 246), stroke_a=t("#bfe6ff"), stroke_b=t("#8fd3ff"), gloss=0.2, inner_glow=t("#8fd3ff", 70))
    made["anime_button_pressed"] = glass("anime_button_pressed", top=t("#1f1d3d", 250), bot=t("#2e2b55", 250), stroke_a=t("#6a63b5"), stroke_b=t("#a99bf0"), gloss=0.0, inner_glow=t("#000000", 90))
    made["anime_button_disabled"] = glass("anime_button_disabled", top=t("#2a2845", 200), bot=t("#23213b", 200), stroke_a=t("#48457a", 200), stroke_b=t("#3a3868", 200), gloss=0.05)
    made["anime_accent"] = glass("anime_accent", top=t("#ffc0e0"), bot=t("#d9b6ff"), stroke_a=t("#ffffff", 230), stroke_b=t("#ffd2ea", 230), gloss=0.34, inner_glow=t("#ffffff", 60))
    made["anime_accent_hover"] = glass("anime_accent_hover", top=t("#ffd2ea"), bot=t("#bfe6ff"), stroke_a=t("#ffffff"), stroke_b=t("#e6f4ff"), gloss=0.4, inner_glow=t("#ffffff", 90))
    made["anime_accent_pressed"] = glass("anime_accent_pressed", top=t("#e48fbe"), bot=t("#b9a0f0"), stroke_a=t("#ffe4f2", 220), stroke_b=t("#ffc2e0", 220), gloss=0.0, inner_glow=t("#5a2a5a", 80))
    # panels, fields (slice 9 / 7)
    made["anime_panel"] = glass("anime_panel", w=26, h=26, r=9, top=t("#2a2750", 205), bot=t("#1f1d3d", 214), stroke_a=t("#ff9ecf", 190), stroke_b=t("#8fd3ff", 150), gloss=0.07, sparkle_corner=t("#ffd2ea", 230))
    made["anime_field"] = glass("anime_field", top=t("#14122a", 238), bot=t("#1c1a36", 238), stroke_a=t("#5b57a3"), stroke_b=t("#7370ad"), gloss=0.0, inner_glow=t("#000000", 70))
    made["anime_field_focus"] = glass("anime_field_focus", top=t("#14122a", 238), bot=t("#1c1a36", 238), stroke_a=t("#8fd3ff"), stroke_b=t("#ff9ecf"), gloss=0.0, inner_glow=t("#8fd3ff", 60))
    # tabs: rounded on top, 7px slice
    made["anime_tab"] = glass("anime_tab", top=t("#2f2c58", 190), bot=t("#25234a", 190), stroke_a=t("#6a63b5", 200), stroke_b=t("#48457a", 200), gloss=0.08, round_top_only=True)
    made["anime_tab_hover"] = glass("anime_tab_hover", top=t("#3a3768", 215), bot=t("#2b2852", 215), stroke_a=t("#8fd3ff", 230), stroke_b=t("#6a63b5", 210), gloss=0.12, round_top_only=True)
    made["anime_tab_selected"] = glass("anime_tab_selected", top=t("#ffc0e0", 255), bot=t("#cdb4ff", 255), stroke_a=t("#ffffff", 235), stroke_b=t("#ffd2ea", 200), gloss=0.32, round_top_only=True, inner_glow=t("#ffffff", 55))
    # checkboxes
    made["anime_check_off"] = check("anime_check_off", edge=t("#7370ad"), top=t("#2a2850"), bot=t("#1b1a34"))
    made["anime_check_off_hover"] = check("anime_check_off_hover", edge=t("#8fd3ff"), top=t("#34316a"), bot=t("#22204a"))
    made["anime_check_on"] = check("anime_check_on", edge=t("#ffe0f0"), top=t("#ffb3da"), bot=t("#c9a8ff"), tick=t("#3a1840"), glow=t("#ffffff", 110))
    made["anime_check_on_hover"] = check("anime_check_on_hover", edge=t("#ffffff"), top=t("#ffcbe5"), bot=t("#bfe6ff"), tick=t("#3a1840"), glow=t("#ffffff", 130))
    made["anime_check_part"] = check("anime_check_part", edge=t("#ffe0f0"), top=t("#ffb3da"), bot=t("#c9a8ff"), dash=t("#3a1840"))
    made["anime_check_off_dis"] = check("anime_check_off_dis", edge=t("#48457a", 200), top=t("#23213b", 200), bot=t("#1b1a30", 200))
    made["anime_check_on_dis"] = check("anime_check_on_dis", edge=t("#6e5a86", 200), top=t("#5a4a78", 220), bot=t("#4a4570", 220), tick=t("#a899b8", 220))
    made["anime_check_part_dis"] = check("anime_check_part_dis", edge=t("#6e5a86", 200), top=t("#5a4a78", 220), bot=t("#4a4570", 220), dash=t("#a899b8", 220))

    made["anime_horizon"] = horizon()
    made["anime_branch"] = branch()

    if "--preview" in sys.argv:
        i = sys.argv.index("--preview")
        preview(made, sys.argv[i + 1] if i + 1 < len(sys.argv) else "/tmp/anime_preview.png")
    print("wrote", len(made), "images to", OUT)
    return 0


def preview(made: dict[str, Image.Image], dest: str) -> None:
    """Rough mock-up of how the pieces sit together (not a screenshot of wq-ui)."""
    W, H = 1280, 800
    sheet = Image.new("RGBA", (W, H), rgba("#1b1a2e"))
    hz = made["anime_horizon"]
    sheet.alpha_composite(hz, (W - hz.width, H - hz.height))
    br = made["anime_branch"]
    sheet.alpha_composite(br, (W - br.width, 0))

    def put(key, sl, size, at):
        sheet.alpha_composite(nine_slice(made[key], sl, size), at)

    pane = Image.new("RGBA", (860, 640), (35, 33, 59, 215))
    pm = Image.new("L", pane.size, 0); ImageDraw.Draw(pm).rounded_rectangle([0, 0, 859, 639], radius=14, fill=255)
    pane.putalpha(ImageChops.multiply(pane.getchannel("A"), pm))
    ImageDraw.Draw(pane).rounded_rectangle([0, 0, 859, 639], radius=14, outline=(255, 158, 207, 90), width=2)
    left = Image.new("RGBA", (330, 700), (35, 33, 59, 205))
    lm = Image.new("L", left.size, 0); ImageDraw.Draw(lm).rounded_rectangle([0, 0, 329, 699], radius=14, fill=255)
    left.putalpha(ImageChops.multiply(left.getchannel("A"), lm))
    sheet.alpha_composite(left, (14, 70))
    sheet.alpha_composite(pane, (360, 110))
    tabs = (("anime_tab_selected", 120), ("anime_tab", 100), ("anime_tab", 100), ("anime_tab_hover", 110))
    x = 372
    for k, w in tabs:
        put(k, (7, 7, 7, 7), (w, 38), (x, 72)); x += w + 4
    put("anime_panel", (9, 9, 9, 9), (400, 250), (390, 140))
    y = 150
    for k in ("anime_button", "anime_button_hover", "anime_button_pressed", "anime_button_disabled", "anime_accent", "anime_accent_hover", "anime_accent_pressed"):
        put(k, (7, 7, 7, 7), (190, 34), (812, y)); y += 44
    put("anime_field", (7, 7, 7, 7), (330, 34), (408, 160))
    put("anime_field_focus", (7, 7, 7, 7), (330, 34), (408, 204))
    xx = 410
    for k in ("anime_check_off", "anime_check_off_hover", "anime_check_on", "anime_check_on_hover", "anime_check_part",
              "anime_check_off_dis", "anime_check_on_dis", "anime_check_part_dis"):
        sheet.alpha_composite(made[k].resize((32, 32), LAN), (xx, 270)); xx += 42
    sheet.save(dest)
    print("preview:", dest)


if __name__ == "__main__":
    sys.exit(main())

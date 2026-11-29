#!/usr/bin/env python3
"""Draw the art for the built-in "Minecraft" theme into ../theme_assets/ (files named mc_*.png).

    python3 tools/make_minecraft_assets.py [--preview /tmp/mc_preview.png]

Everything here is original pixel art generated from code (seeded, so re-running gives the same
files). It imitates the *look* of the game's GUI (black outline, light top-left bevel, dark
bottom-right shade, notched corners, inventory-slot fields, a square moon, cube trees), but copies
no texture, sprite or file from the game. Not affiliated with Mojang or Microsoft.

Frames are nine-slice images used from the theme's QSS as
    border: 6px solid transparent; border-image: url("@assets/mc_button.png") 6 6 6 6 stretch stretch;
(3 art pixels at 2 screen pixels each = 6 px per corner). Change a colour in PAL and re-run to re-skin.
Needs Pillow.
"""
from __future__ import annotations

import math
import random
import sys
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _art import nine_slice, rgba  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "theme_assets"
S = 2                                           # screen pixels per art pixel for UI frames

INK = "#0b0b0d"
PAL = {
    # stone button
    "btn": "#5f5f66", "btn_hi": "#9c9ca6", "btn_lo": "#3b3b41", "btn_lo2": "#2e2e33",
    # hovered: cool blue-grey, white outline
    "hov": "#656b92", "hov_hi": "#a3aad6", "hov_lo": "#3f4366", "hov_lo2": "#323553",
    # pressed: inverted bevel
    "prs": "#4a4a50", "prs_hi": "#26262a", "prs_lo": "#85858d",
    # disabled
    "dis": "#37373c", "dis_edge": "#1b1b1e", "dis_lo": "#2b2b2f",
    # emerald accent
    "acc": "#4cc23f", "acc_hi": "#9af487", "acc_lo": "#2d7f25", "acc_lo2": "#22621c",
    "acc_hov": "#66dd55", "acc_hov_hi": "#c4ffb5", "acc_prs": "#34912c",
    # panels / fields
    "panel": "#25252b", "panel_hi": "#4b4b53", "panel_lo": "#151518",
    "well": "#0d0d10", "well_edge": "#8c8c96", "well_focus": "#ffffff",
    # tabs
    "tab": "#303037", "tab_hi": "#55555e", "tab_lo": "#222227",
    # scroll handle
    "scr": "#7d7d86", "scr_hi": "#b9b9c3", "scr_lo": "#4a4a51",
}


def _scale(grid, n, scale, name):
    img = Image.new("RGBA", (n * scale, n * scale), (0, 0, 0, 0))
    px = img.load()
    for y in range(n):
        for x in range(n):
            c = grid[y][x]
            if c is None:
                continue
            for dy in range(scale):
                for dx in range(scale):
                    px[x * scale + dx, y * scale + dy] = c
    img.save(OUT / f"{name}.png", optimize=True)
    return img


def bevel(name, *, fill, outline=INK, hi=None, lo=None, lo2=None, slice_art=3, open_bottom=False,
          notch=True, fill_a=255, outline_a=255):
    """One nine-slice frame. Art size is (2*slice_art+2)^2 so the stretchable middle is 2 art px wide."""
    n = slice_art * 2 + 2
    last = n - 1
    F, O = rgba(fill, fill_a), rgba(outline, outline_a)
    g = [[F] * n for _ in range(n)]
    for i in range(n):                                  # outline
        g[0][i] = g[last][i] = g[i][0] = g[i][last] = O
    if lo2 and slice_art >= 3:                          # second shade row, bottom only
        for x in range(2, n - 2):
            g[n - 3][x] = rgba(lo2)
    if lo:                                              # bottom row + right column
        for x in range(1, n - 1):
            g[n - 2][x] = rgba(lo)
        for y in range(1, n - 1):
            g[y][n - 2] = rgba(lo)
    if hi:                                              # top row + left column
        for x in range(1, n - 2):
            g[1][x] = rgba(hi)
        for y in range(1, n - 2):
            g[y][1] = rgba(hi)
    if open_bottom:                                     # tab that melts into the pane below it
        for y in (n - 2, last):
            for x in range(n):
                g[y][x] = O if x in (0, last) else F
    if notch:
        g[0][0] = g[0][last] = None
        if not open_bottom:
            g[last][0] = g[last][last] = None
    return _scale(g, n, S, name)


def check_box(name, edge, fill, tick=None, dash=None, glow=None):
    """16x16 checkbox indicator: 8x8 art pixels at 2 screen px. Slot with a pixel tick or dash."""
    n = 8
    g = [[None] * n for _ in range(n)]
    for y in range(n):
        for x in range(n):
            if x in (0, n - 1) or y in (0, n - 1):
                g[y][x] = rgba(edge)
            else:
                g[y][x] = rgba(fill)
    g[0][0] = g[0][n - 1] = g[n - 1][0] = g[n - 1][n - 1] = None
    if glow:                                            # lit inner rim when ticked
        for i in range(1, n - 1):
            g[1][i] = g[n - 2][i] = g[i][1] = g[i][n - 2] = rgba(glow)
    if tick:
        # 6 wide, 5 tall pixel tick inside the 6x6 interior
        for (y, x) in ((1, 5), (2, 4), (2, 5), (3, 1), (3, 3), (3, 4), (4, 1), (4, 2), (4, 3), (5, 2)):
            if 1 <= y < n - 1 and 1 <= x < n - 1:
                g[y][x] = rgba(tick)
    if dash:
        for y in (3, 4):
            for x in range(2, 6):
                g[y][x] = rgba(dash)
    return _scale(g, n, S, name)


def bg_tile(rnd: random.Random) -> Image.Image:
    """Deepslate-ish window tile: 16x16 art pixels at 4 px = 64 px. Very low contrast so text stays readable."""
    n, sc = 16, 4
    base = [rgba(c) for c in ("#1b1b20", "#1d1d22", "#1f1f25", "#202027", "#18181c")]
    fleck = [rgba(c) for c in ("#1f2a2c", "#262230")]            # faint teal/violet ore tint, rare
    img = Image.new("RGBA", (n * sc, n * sc))
    px = img.load()
    cells = [[rnd.choice(base) for _ in range(n)] for _ in range(n)]
    for _ in range(6):                                           # 2x2 clumps so it reads as stone, not static
        cx, cy = rnd.randrange(n), rnd.randrange(n)
        c = rnd.choice(base)
        for dy in range(2):
            for dx in range(2):
                cells[(cy + dy) % n][(cx + dx) % n] = c
    for _ in range(3):
        cells[rnd.randrange(n)][rnd.randrange(n)] = rnd.choice(fleck)
    for y in range(n):
        for x in range(n):
            for dy in range(sc):
                for dx in range(sc):
                    px[x * sc + dx, y * sc + dy] = cells[y][x]
    img.save(OUT / "mc_bg.png", optimize=True)
    return img


def bar_tile(rnd: random.Random) -> Image.Image:
    """Plain stone strip for the tool bar and status bar (no brick lines): 16x16 art pixels at 2 px = 32 px."""
    n, sc = 16, 2
    stone = [rgba(c) for c in ("#2a2a30", "#2c2c33", "#2e2e35", "#28282e", "#303037")]
    img = Image.new("RGBA", (n * sc, n * sc))
    px = img.load()
    cells = [[rnd.choice(stone) for _ in range(n)] for _ in range(n)]
    for _ in range(8):                                           # small clumps so it reads as stone
        cx, cy = rnd.randrange(n), rnd.randrange(n)
        c = rnd.choice(stone)
        for dy in range(2):
            for dx in range(2):
                cells[(cy + dy) % n][(cx + dx) % n] = c
    for y in range(n):
        for x in range(n):
            for dy in range(sc):
                for dx in range(sc):
                    px[x * sc + dx, y * sc + dy] = cells[y][x]
    img.save(OUT / "mc_bar.png", optimize=True)
    return img


# ---------------------------------------------------------------- the night scene
def scene() -> Image.Image:
    """Seamless (tiles left-right) night landscape, transparent sky so the window tile shows through.
    256 x 76 art pixels at 4 px = 1024 x 304. Anchored bottom-left, repeat-x, behind the translucent panels."""
    W, H, sc = 256, 76, 4
    rnd = random.Random(20261128)
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    px = img.load()

    def put(x, y, c):
        if 0 <= y < H:
            px[x % W, y] = c

    def over(x, y, c):                                   # alpha-over, for glows
        if not (0 <= y < H):
            return
        x %= W
        r, g, b, a = px[x, y]
        ca = c[3] / 255
        aa = ca + (a / 255) * (1 - ca)
        if aa <= 0:
            return
        mixc = [int((c[i] * ca + (r, g, b)[i] * (a / 255) * (1 - ca)) / aa) for i in range(3)]
        px[x, y] = (mixc[0], mixc[1], mixc[2], int(aa * 255))

    # stars
    for _ in range(70):
        x, y = rnd.randrange(W), rnd.randrange(0, 34)
        col = rnd.choice([(255, 255, 255), (205, 222, 255), (255, 240, 205)])
        put(x, y, (*col, rnd.choice([60, 95, 140, 190, 230])))
    # a few brighter stars with a plus-shaped twinkle
    for _ in range(5):
        x, y = rnd.randrange(8, W - 8), rnd.randrange(3, 26)
        put(x, y, (255, 255, 255, 240))
        for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
            put(x + dx, y + dy, (200, 220, 255, 90))

    # clouds: flat stepped rectangles, as in the game
    for cx, cy, w in ((18, 15, 24), (96, 9, 18), (150, 20, 28), (226, 12, 20)):
        for (ox, oy, ww, hh) in ((0, 0, w, 2), (3, -1, w - 7, 1), (2, 2, w - 4, 1)):
            for y in range(cy + oy, cy + oy + hh):
                for x in range(cx + ox, cx + ox + ww):
                    over(x, y, (190, 205, 235, 34))

    # square moon with halo
    mx, my, ms = 188, 6, 9
    for d, a in ((6, 10), (5, 16), (4, 26), (3, 40), (2, 60), (1, 85)):
        for y in range(my - d, my + ms + d):
            for x in range(mx - d, mx + ms + d):
                if not (mx <= x < mx + ms and my <= y < my + ms):
                    over(x, y, (190, 205, 255, a // 3))
    for y in range(ms):
        for x in range(ms):
            put(mx + x, my + y, rgba("#eef2fb"))
    for (x, y, w, h) in ((1, 1, 2, 2), (5, 2, 2, 1), (2, 5, 1, 2), (6, 6, 2, 2), (4, 4, 1, 1)):
        for yy in range(h):
            for xx in range(w):
                put(mx + x + xx, my + y + yy, rgba("#cdd5e6"))

    # hills: sums of integer-period sines, so the strip loops seamlessly; steps of 2 art px read as blocks
    def ridge(base, parts, step=2, minrun=5):
        hs = []
        for x in range(W):
            v = base + sum(a * math.sin(2 * math.pi * k * x / W + p) for a, k, p in parts)
            hs.append(int(round(v / step)) * step)
        for _ in range(3):                               # drop 1-block spikes so every step is a few blocks wide
            for x in range(W):
                run = 1
                while hs[(x + run) % W] == hs[x] and run < minrun:
                    run += 1
                if run < minrun and hs[(x - 1) % W] != hs[x] and hs[(x + 1) % W] != hs[x]:
                    hs[x] = hs[(x - 1) % W]
        return hs

    far = ridge(40, [(7, 2, 0.4), (4, 5, 1.7), (2, 11, 0.2)])
    mid = ridge(52, [(5, 3, 2.2), (3, 7, 0.9), (2, 13, 2.6)])
    gnd = ridge(64, [(2.4, 3, 1.1), (1.6, 8, 2.0)], step=2, minrun=6)

    far_c, far_e = rgba("#1b2742", 238), rgba("#273760", 238)
    mid_c, mid_e = rgba("#143129", 245), rgba("#1d4a3a", 245)
    for x in range(W):
        for y in range(far[x], H):
            put(x, y, far_c)
        put(x, far[x], far_e)
        for y in range(mid[x], H):
            put(x, y, mid_c if (x + y) % 7 else rgba("#163a30", 245))
        put(x, mid[x], mid_e)

    def tree(x, base_y, h, leaf_a, leaf_b, leaf_c, trunk="#5a3f26", small=False):
        th = h
        for y in range(base_y - th, base_y):
            for dx in range(0 if small else 0, 1 if small else 2):
                put(x + dx, y, rgba(trunk))
        lw = 3 if small else 5
        top = base_y - th
        for dy in range(-3 if not small else -2, 1):
            wlev = lw if dy > -3 or small else lw - 2
            for dx in range(-(wlev // 2), wlev // 2 + 1):
                col = rnd.choice([leaf_a, leaf_a, leaf_b, leaf_c])
                put(x + dx + (0 if small else 0), top + dy, rgba(col))
        if not small:
            for dx in range(-1, 2):
                put(x + dx, top - 4, rgba(leaf_b))

    for tx in (14, 61, 118, 172, 233):                   # trees on the mid hills, dark and small
        tree(tx, mid[tx % W] + 1, 4, "#1d4f35", "#17402b", "#235c3d", trunk="#2c2418", small=True)

    # ground: grass cap, dirt, stone pockets, a little ore
    grass_t = [rgba(c) for c in ("#5fae3b", "#68b943", "#58a436")]
    grass_s = [rgba(c) for c in ("#4a8f31", "#44862d")]
    dirt = [rgba(c) for c in ("#6b4a2f", "#73512f", "#654529", "#7a5736")]
    stone = [rgba(c) for c in ("#6f6f77", "#62626a", "#7a7a82")]
    for x in range(W):
        gh = gnd[x]
        for y in range(gh, H):
            depth = y - gh
            if depth == 0:
                c = rnd.choice(grass_t)
            elif depth == 1:
                c = rnd.choice(grass_s) if rnd.random() < 0.7 else rnd.choice(dirt)
            else:
                c = rnd.choice(dirt)
            put(x, y, c)
    for _ in range(26):                                  # stone pockets
        x, y = rnd.randrange(W), rnd.randrange(66, H - 1)
        w, h = rnd.choice([(3, 2), (2, 2), (4, 2), (2, 1)])
        for yy in range(h):
            for xx in range(w):
                if y + yy > gnd[(x + xx) % W] + 2:
                    put(x + xx, y + yy, rnd.choice(stone))
    for _ in range(14):                                  # coal
        x, y = rnd.randrange(W), rnd.randrange(68, H)
        if y > gnd[x] + 2:
            put(x, y, rgba("#1b1b1f"))
            put(x + 1, y, rgba("#26262b"))
    for ore, n in (("#3df083", 3), ("#5be8f2", 2)):       # emerald and diamond-ish flecks
        for _ in range(n):
            x, y = rnd.randrange(W), rnd.randrange(70, H)
            if y > gnd[x] + 3:
                put(x, y, rgba(ore))
                put(x + 1, y + 1, rgba(ore))

    for tx in (36, 96, 150, 208):                         # trees on the grass
        tree(tx, gnd[tx] , 6, "#2f7a2b", "#3b9035", "#256a24")

    for tx in (72, 132, 196, 246):                        # torches with a warm dithered glow
        base = gnd[tx]
        for y in range(base - 4, base):
            put(tx, y, rgba("#6b4a2f"))
        put(tx, base - 5, rgba("#ffe27a"))
        put(tx, base - 6, rgba("#ffb02e"))
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                d = abs(dx) + abs(dy)
                if 0 < d <= 5 and (dx + dy) % 2 == 0:
                    over(tx + dx, base - 5 + dy, (255, 176, 46, max(0, 70 - d * 12)))
    big = img.resize((W * sc, H * sc), Image.NEAREST)
    big.save(OUT / "mc_scene.png", optimize=True)
    return big


# ---------------------------------------------------------------- build everything
def main() -> int:
    OUT.mkdir(exist_ok=True)
    P = PAL
    rnd = random.Random(7)
    made: dict[str, Image.Image] = {
        "mc_button":          bevel("mc_button", fill=P["btn"], hi=P["btn_hi"], lo=P["btn_lo"], lo2=P["btn_lo2"]),
        "mc_button_hover":    bevel("mc_button_hover", fill=P["hov"], outline="#ffffff", hi=P["hov_hi"], lo=P["hov_lo"], lo2=P["hov_lo2"]),
        "mc_button_pressed":  bevel("mc_button_pressed", fill=P["prs"], hi=P["prs_hi"], lo=P["prs_lo"]),
        "mc_button_disabled": bevel("mc_button_disabled", fill=P["dis"], outline=P["dis_edge"], lo=P["dis_lo"]),
        "mc_accent":          bevel("mc_accent", fill=P["acc"], hi=P["acc_hi"], lo=P["acc_lo"], lo2=P["acc_lo2"]),
        "mc_accent_hover":    bevel("mc_accent_hover", fill=P["acc_hov"], outline="#ffffff", hi=P["acc_hov_hi"], lo=P["acc_lo"], lo2=P["acc_lo2"]),
        "mc_accent_pressed":  bevel("mc_accent_pressed", fill=P["acc_prs"], hi=P["acc_lo2"], lo=P["acc_hi"]),
        # panels and fields are slightly see-through so the scene behind the window shows
        "mc_panel":           bevel("mc_panel", fill=P["panel"], hi=P["panel_hi"], lo=P["panel_lo"], lo2=P["panel_lo"], fill_a=222),
        "mc_field":           bevel("mc_field", fill=P["well"], outline=P["well_edge"], notch=False, fill_a=238),
        "mc_field_focus":     bevel("mc_field_focus", fill=P["well"], outline=P["well_focus"], notch=False, fill_a=238),
        # tabs: slice of 2 art px (4 px)
        "mc_tab":             bevel("mc_tab", fill=P["tab"], hi=P["tab_hi"], lo=P["tab_lo"], slice_art=2),
        "mc_tab_hover":       bevel("mc_tab_hover", fill="#3b3b44", hi="#7b7b86", lo=P["tab_lo"], slice_art=2),
        "mc_tab_selected":    bevel("mc_tab_selected", fill=P["panel"], hi="#6fe34a", lo=P["panel"], slice_art=2, fill_a=232),
        "mc_scroll":          bevel("mc_scroll", fill=P["scr"], hi=P["scr_hi"], lo=P["scr_lo"], slice_art=2),
        "mc_scroll_hover":    bevel("mc_scroll_hover", fill="#9a9aa5", hi="#d6d6e0", lo=P["scr_lo"], slice_art=2),
        # checkboxes (inventory slot + pixel tick)
        "mc_check_off":       check_box("mc_check_off", P["well_edge"], P["well"]),
        "mc_check_off_hover": check_box("mc_check_off_hover", "#ffffff", "#17171c"),
        "mc_check_on":        check_box("mc_check_on", P["well_edge"], P["well"], tick="#6fe34a", glow="#1f3a1a"),
        "mc_check_on_hover":  check_box("mc_check_on_hover", "#ffffff", "#17171c", tick="#9af487", glow="#27481f"),
        "mc_check_part":      check_box("mc_check_part", P["well_edge"], P["well"], dash="#6fe34a"),
        "mc_check_off_dis":   check_box("mc_check_off_dis", "#46464d", "#141417"),
        "mc_check_on_dis":    check_box("mc_check_on_dis", "#46464d", "#141417", tick="#3f6a37"),
        "mc_check_part_dis":  check_box("mc_check_part_dis", "#46464d", "#141417", dash="#3f6a37"),
    }
    made["mc_bg"] = bg_tile(rnd)
    made["mc_bar"] = bar_tile(rnd)
    made["mc_scene"] = scene()

    if "--preview" in sys.argv:
        i = sys.argv.index("--preview")
        dest = sys.argv[i + 1] if i + 1 < len(sys.argv) else "/tmp/mc_preview.png"
        preview(made, dest)
    print("wrote", len(made), "images to", OUT)
    return 0


def preview(made: dict[str, Image.Image], dest: str) -> None:
    """Rough mock-up of how the pieces sit together (not a screenshot of wq-ui)."""
    W, H = 1180, 700
    sheet = Image.new("RGBA", (W, H), rgba("#1d1d22"))
    tile = made["mc_bg"]
    for y in range(0, H, tile.height):
        for x in range(0, W, tile.width):
            sheet.alpha_composite(tile, (x, y))
    sc = made["mc_scene"]
    for x in range(0, W, sc.width):
        sheet.alpha_composite(sc, (x, H - sc.height))
    bar = made["mc_bar"]
    for x in range(0, W, bar.width):
        for y in range(0, 52, bar.height):
            sheet.alpha_composite(bar, (x, y))

    def put(key, slice_px, size, at):
        sheet.alpha_composite(nine_slice(made[key], slice_px, size), at)

    s6 = (6, 6, 6, 6)
    # panels
    put("mc_panel", s6, (330, 520), (20, 70))
    put("mc_panel", s6, (780, 520), (370, 70))
    # tabs
    for i, (k, w) in enumerate((("mc_tab_selected", 120), ("mc_tab", 100), ("mc_tab", 100), ("mc_tab_hover", 110))):
        put(k, (4, 4, 4, 4), (w, 34), (390 + sum((120, 100, 100, 110)[:i]) + i * 3, 82))
    # buttons in each state
    y = 150
    for k in ("mc_button", "mc_button_hover", "mc_button_pressed", "mc_button_disabled", "mc_accent", "mc_accent_hover", "mc_accent_pressed"):
        put(k, s6, (210, 38), (400, y))
        y += 48
    # fields + scroll handle
    put("mc_field", s6, (330, 36), (640, 160))
    put("mc_field_focus", s6, (330, 36), (640, 206))
    put("mc_scroll", (4, 4, 4, 4), (14, 120), (1100, 150))
    put("mc_scroll_hover", (4, 4, 4, 4), (14, 120), (1124, 150))
    # checkboxes
    x = 640
    for k in ("mc_check_off", "mc_check_off_hover", "mc_check_on", "mc_check_on_hover", "mc_check_part",
              "mc_check_off_dis", "mc_check_on_dis", "mc_check_part_dis"):
        sheet.alpha_composite(made[k].resize((32, 32), Image.NEAREST), (x, 270))
        x += 44
    sheet.save(dest)
    print("preview:", dest)


if __name__ == "__main__":
    sys.exit(main())

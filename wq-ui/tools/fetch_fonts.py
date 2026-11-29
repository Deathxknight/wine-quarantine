#!/usr/bin/env python3
"""Download the Monocraft font (SIL Open Font License 1.1) for the Minecraft theme.

    python3 tools/fetch_fonts.py            # into theme_assets/fonts/ (wq-ui loads it at startup)
    python3 tools/fetch_fonts.py --user     # into ~/.local/share/fonts instead, then runs fc-cache
    python3 tools/fetch_fonts.py --url URL  # use another mirror

Monocraft by Idrees Hassan: https://github.com/IdreesInc/Monocraft. The font is not shipped in this repo; this
fetches it (and its licence text) straight from the project. Restart wq-ui afterwards.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
FONT_URLS = [
    "https://cdn.jsdelivr.net/gh/IdreesInc/Monocraft@main/dist/Monocraft-ttf/Monocraft.ttf",
    "https://raw.githubusercontent.com/IdreesInc/Monocraft/main/dist/Monocraft-ttf/Monocraft.ttf",
]
LICENSE_URLS = [
    "https://cdn.jsdelivr.net/gh/IdreesInc/Monocraft@main/LICENSE",
    "https://raw.githubusercontent.com/IdreesInc/Monocraft/main/LICENSE",
]
MAGIC = (b"\x00\x01\x00\x00", b"OTTO", b"true", b"ttcf")


def get(urls: list[str], what: str) -> bytes | None:
    for u in urls:
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "wq-ui-fetch-fonts"}), timeout=30) as r:
                data = r.read()
            print(f"  {what}: {u} ({len(data) // 1024} KiB)")
            return data
        except Exception as e:  # noqa: BLE001  any network problem just means try the next mirror
            print(f"  {what}: {u} failed ({e})")
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--user", action="store_true", help="install into ~/.local/share/fonts")
    ap.add_argument("--url", help="font URL to use instead of the defaults")
    a = ap.parse_args()
    dest = Path.home() / ".local/share/fonts" if a.user else HERE / "theme_assets" / "fonts"
    dest.mkdir(parents=True, exist_ok=True)
    font = get([a.url] if a.url else FONT_URLS, "font")
    if font is None:
        print("Could not download Monocraft. Get Monocraft.ttf from https://github.com/IdreesInc/Monocraft/releases\n"
              f"and copy it into {dest}", file=sys.stderr)
        return 1
    if len(font) < 50_000 or not font.startswith(MAGIC):
        print("That download is not a font file; nothing written.", file=sys.stderr)
        return 1
    (dest / "Monocraft.ttf").write_bytes(font)
    lic = get(LICENSE_URLS, "licence")
    if lic:
        (dest / "Monocraft-LICENSE.txt").write_bytes(lic)
    else:
        print("  (licence text not fetched: keep a copy of the OFL with the font if you redistribute it)")
    if a.user and shutil.which("fc-cache"):
        subprocess.run(["fc-cache", "-f", str(dest)], check=False)
    print(f"installed {dest / 'Monocraft.ttf'}. Restart wq-ui, then pick Settings -> Theme -> Minecraft.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

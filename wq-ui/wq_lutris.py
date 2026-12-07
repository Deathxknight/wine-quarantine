#!/usr/bin/env python3
"""Show a wine-quarantine game in Lutris and launch it through wq.

    python3 wq-ui/wq_lutris.py add <gamedir> [--name NAME] [--stub STUB]   add (or refresh) one game
    python3 wq-ui/wq_lutris.py remove <gamedir>                            take it out of Lutris again
    python3 wq-ui/wq_lutris.py status                                      say where Lutris' library was found
    python3 wq-ui/wq_lutris.py search <words>                              search lutris.net for stubs (what the window does)

wq-ui's "Add to Lutris" button does the same. NAME is what Lutris shows; STUB is the game's slug on lutris.net
(the last part of lutris.net/games/<stub>), which Lutris uses to download the cover art and banner. Both are
remembered per game in <gamedir>/lutris.conf (NAME=, STUB=), so the dialog offers them again next time.

The game is added as a plain "Linux" game whose executable is the game's own launch-quarantine.sh, so Lutris only
starts the wrapper and the sandbox, scans and monitor all run exactly as from wq-ui. Lutris' own runners, Wine
prefixes and settings are never involved.

What it touches, and only this:
  <lutris data>/pga.db              one row per game, marked installer_slug = "wine-quarantine"
  <lutris config>/games/wq-*.yml    that game's config file
Rows it did not create are never changed or removed. pga.db is copied to pga.db.wq-bak before the first write.
Lutris reads its library when it starts, so restart Lutris to see a new game. Removing a game in wq-ui also
takes it out of Lutris (WQ_LUTRIS_SYNC=0 turns that off). No Lutris (no pga.db) is not an error.

Paths: WQ_LUTRIS_DATA / WQ_LUTRIS_CONFIG override the usual ~/.local/share/lutris and ~/.config/lutris
(the tests use this). The Flatpak build of Lutris cannot run a launcher on the host, so it is not looked for.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import sys
import time
from pathlib import Path
import urllib.error
import urllib.request
from urllib.parse import urlencode

MARK = "wine-quarantine"          # installer_slug on every row this module owns
LAUNCHER = "launch-quarantine.sh"


class LutrisError(Exception):
    pass


def lutris_dirs() -> tuple[Path, Path] | None:
    """(data dir, config dir) of a Lutris that has a library database, or None."""
    home = Path.home()
    data = Path(os.environ.get("WQ_LUTRIS_DATA") or
                Path(os.environ.get("XDG_DATA_HOME") or home / ".local/share") / "lutris")
    conf = Path(os.environ.get("WQ_LUTRIS_CONFIG") or
                Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "lutris")
    return (data, conf) if (data / "pga.db").is_file() else None


def slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "game"


def _yaml_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)       # a JSON string is a valid YAML double-quoted scalar


def _config_text(gamedir: Path) -> str:
    return ("game:\n"
            f"  exe: {_yaml_str(str(gamedir / LAUNCHER))}\n"
            f"  working_dir: {_yaml_str(str(gamedir))}\n"
            "system: {}\n")


def _connect(db: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db), timeout=10)
    con.row_factory = sqlite3.Row
    return con


def _backup_once(db: Path) -> None:
    bak = db.with_name(db.name + ".wq-bak")
    if bak.exists():
        return
    src = sqlite3.connect(str(db), timeout=10)
    try:
        dst = sqlite3.connect(str(bak))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


def _our_row(con: sqlite3.Connection, gamedir: Path):
    return con.execute("SELECT * FROM games WHERE installer_slug = ? AND directory = ?",
                       (MARK, str(gamedir))).fetchone()


REG_FILE = "lutris.conf"
_STUB_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


SEARCH_URL = "https://lutris.net/api/games"
SEARCH_MAX = 20


def search_url(query: str) -> str:
    """lutris.net's public game search for `query`."""
    return SEARCH_URL + "?" + urlencode({"search": query.strip()[:255]})


def parse_search(raw: bytes | str) -> list[dict]:
    """[{"name", "slug", "year", "platforms"}] from a lutris.net search reply; [] for anything unreadable.
    Entries whose slug is not a usable stub are skipped, and so are repeats."""
    try:
        data = json.loads(raw)
        rows = data["results"] if isinstance(data, dict) else data
        out, seen = [], set()
        for r in rows:
            slug, name = str(r.get("slug", "")).strip(), str(r.get("name", "")).strip()
            if not name or not valid_stub(slug) or slug in seen:
                continue
            seen.add(slug)
            plats = [p.get("name", "") if isinstance(p, dict) else str(p) for p in (r.get("platforms") or [])]
            out.append({"name": name, "slug": slug, "year": r.get("year") or "", "platforms": [x for x in plats if x]})
            if len(out) >= SEARCH_MAX:
                break
        return out
    except (ValueError, KeyError, TypeError, AttributeError):
        return []


_AGENTS = ("wine-quarantine/1.0", "Mozilla/5.0 (X11; Linux x86_64) wine-quarantine")


def search(query: str, timeout: float = 10.0) -> list[dict]:
    """Search lutris.net for games (see parse_search for the rows). Raises LutrisError with the reason in plain
    words when the site can't be reached or doesn't give a usable answer. Python's own HTTPS client is used, so
    the system's certificates and proxy settings apply. A 403 is retried once with a browser-style User-Agent."""
    last = "no answer"
    for agent in _AGENTS:
        req = urllib.request.Request(search_url(query), headers={"User-Agent": agent, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read(2_000_000)
        except urllib.error.HTTPError as e:
            last = f"lutris.net answered HTTP {e.code}"
            if e.code == 403:
                continue
            raise LutrisError(last) from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            reason = getattr(e, "reason", e)
            raise LutrisError(f"{type(reason).__name__}: {reason}") from None
        try:
            data = json.loads(raw)
        except ValueError:
            raise LutrisError("lutris.net did not answer with JSON (a captcha or maintenance page?)") from None
        if not (isinstance(data, list) or (isinstance(data, dict) and "results" in data)):
            raise LutrisError("lutris.net answered in a layout this version doesn't know")
        return parse_search(raw)
    raise LutrisError(last)


def valid_stub(stub: str) -> bool:
    return bool(_STUB_RE.match(stub))


def read_registration(gamedir: str | Path) -> dict[str, str]:
    """{"NAME": ..., "STUB": ...} saved for this game; empty when it was never added."""
    out: dict[str, str] = {}
    try:
        for ln in (Path(gamedir) / REG_FILE).read_text(encoding="utf-8").splitlines():
            if "=" in ln and not ln.lstrip().startswith("#"):
                k, v = ln.split("=", 1)
                if k.strip() in ("NAME", "STUB"):
                    out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def write_registration(gamedir: str | Path, name: str, stub: str) -> None:
    (Path(gamedir) / REG_FILE).write_text(
        f"# shown in Lutris / lutris.net slug used for its art\nNAME={name}\nSTUB={stub}\n", encoding="utf-8")


def is_listed(gamedir: str | Path) -> bool:
    found = lutris_dirs()
    if found is None:
        return False
    con = _connect(found[0] / "pga.db")
    try:
        return _our_row(con, Path(os.path.abspath(str(gamedir)))) is not None
    except sqlite3.Error:
        return False
    finally:
        con.close()


def add(gamedir: str | Path, name: str | None = None, stub: str | None = None) -> str:
    """Add or refresh one game. Returns 'added', 'updated' or 'no-lutris'.
    name: what Lutris shows (default: the saved one, else the folder name). stub: the lutris.net slug used for the
    art (default: the saved one, else made from the name). What was used is saved in lutris.conf."""
    gd = Path(gamedir).resolve()
    if not (gd / LAUNCHER).is_file():
        raise LutrisError(f"{gd} has no {LAUNCHER}")
    saved = read_registration(gd)
    name = (name if name is not None else saved.get("NAME") or gd.name).strip()
    if not name or "\n" in name or "\r" in name:
        raise LutrisError("the game name must be one non-empty line")
    stub = (stub if stub is not None else saved.get("STUB") or slugify(name)).strip().lower()
    if not valid_stub(stub):
        raise LutrisError("the stub can only use a-z, 0-9 and '-' (it is the slug in lutris.net/games/<stub>)")
    found = lutris_dirs()
    if found is None:
        return "no-lutris"
    data, conf = found
    db = data / "pga.db"
    _backup_once(db)
    con = _connect(db)
    try:
        cols = {r["name"] for r in con.execute("PRAGMA table_info(games)")}
        if not {"name", "slug", "runner", "configpath"} <= cols:
            raise LutrisError("pga.db has no games table in a layout this version understands")
        row = _our_row(con, gd)
        games_dir = conf / "games"
        games_dir.mkdir(parents=True, exist_ok=True)
        if row is not None and row["configpath"]:
            configpath = row["configpath"]
        else:
            configpath = f"wq-{stub}-{int(time.time())}"
        (games_dir / f"{configpath}.yml").write_text(_config_text(gd), encoding="utf-8")
        values = {
            "name": name, "slug": stub, "installer_slug": MARK, "platform": "Linux",
            "runner": "linux", "executable": str(gd / LAUNCHER), "directory": str(gd),
            "installed": 1, "configpath": configpath, "hidden": 0,
            "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        values = {k: v for k, v in values.items() if k in cols}
        if row is None:
            if "installed_at" in cols:
                values["installed_at"] = int(time.time())
            keys = list(values)
            con.execute(f"INSERT INTO games ({', '.join(keys)}) VALUES ({', '.join('?' * len(keys))})",
                        [values[k] for k in keys])
            result = "added"
        else:
            sets = ", ".join(f"{k} = ?" for k in values)
            con.execute(f"UPDATE games SET {sets} WHERE id = ?", [*values.values(), row["id"]])
            result = "updated"
        con.commit()
    finally:
        con.close()
    write_registration(gd, name, stub)
    return result


def remove(gamedir: str | Path) -> str:
    """Take one game out of Lutris. Returns 'removed', 'absent' or 'no-lutris'."""
    gd = Path(os.path.abspath(str(gamedir)))
    found = lutris_dirs()
    if found is None:
        return "no-lutris"
    data, conf = found
    con = _connect(data / "pga.db")
    try:
        row = _our_row(con, gd)
        if row is None:                                   # the folder may have been reached through a symlink
            row = _our_row(con, Path(str(gamedir)))
        if row is None:
            return "absent"
        cfg = row["configpath"]
        con.execute("DELETE FROM games WHERE id = ?", (row["id"],))
        con.commit()
    finally:
        con.close()
    if cfg and cfg.startswith("wq-"):                     # only ever delete a file this module wrote
        (conf / "games" / f"{cfg}.yml").unlink(missing_ok=True)
    return "removed"


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd = argv[1]
    try:
        if cmd == "search" and len(argv) >= 3:
            rows = search(" ".join(argv[2:]))
            for r in rows:
                extra = ", ".join(x for x in (str(r["year"]) if r["year"] else "", *r["platforms"][:3]) if x)
                print(f"{r['slug']:40} {r['name']}" + (f"  ({extra})" if extra else ""))
            if not rows:
                print("No match on lutris.net")
            return 0
        if cmd == "status":
            found = lutris_dirs()
            print(f"Lutris library: {found[0] / 'pga.db'}" if found else "Lutris not found; nothing to do")
            return 0
        if cmd in ("add", "remove") and len(argv) >= 3:
            opts = dict(zip(argv[3::2], argv[4::2]))
            if len(argv) % 2 == 0 or not set(opts) <= {"--name", "--stub"} or (cmd == "remove" and opts):
                raise LutrisError("usage: add <gamedir> [--name NAME] [--stub STUB] | remove <gamedir>")
            r = (remove(argv[2]) if cmd == "remove" else add(argv[2], opts.get("--name"), opts.get("--stub")))
            msg = {"added": "Added to Lutris (restart Lutris to see it)",
                   "updated": "Lutris entry refreshed",
                   "removed": "Removed from Lutris",
                   "absent": "Not in Lutris, nothing to remove",
                   "no-lutris": "Lutris not found, skipped"}[r]
            print(f"{msg}: {Path(argv[2]).name}")
            return 0
    except (LutrisError, sqlite3.Error, OSError) as e:
        print(f"Lutris: {e}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""wq_lutris adds/removes games in a (fake) Lutris library and never touches rows it did not create."""
import os, sqlite3, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
fails = 0
def check(name, ok):
    global fails
    print(("ok   " if ok else "FAIL ") + name)
    fails += 0 if ok else 1

T = Path(tempfile.mkdtemp())
os.environ["WQ_LUTRIS_DATA"] = str(T / "data")
os.environ["WQ_LUTRIS_CONFIG"] = str(T / "conf")
import wq_lutris as L

def make_game(name):
    g = T / "q" / name
    g.mkdir(parents=True)
    (g / "launch-quarantine.sh").write_text("#!/bin/sh\n")
    return g

g1, g2 = make_game("My Game"), make_game("Other")

check("no Lutris -> nothing done, no error", L.add(g1) == "no-lutris" and L.remove(g1) == "no-lutris")
check("no Lutris -> nothing created", not (T / "data").exists() and not (T / "conf").exists())

# a Lutris-shaped library with a game of the user's own
(T / "data").mkdir()
db = T / "data" / "pga.db"
con = sqlite3.connect(db)
con.execute("""CREATE TABLE games (id INTEGER PRIMARY KEY, name TEXT, sortname TEXT, slug TEXT, installer_slug TEXT,
  parent_slug TEXT, platform TEXT, runner TEXT, executable TEXT, directory TEXT, updated DATETIME, lastplayed INTEGER,
  installed INTEGER, installed_at INTEGER, year INTEGER, configpath TEXT, playtime REAL, hidden INTEGER)""")
con.execute("INSERT INTO games (name, slug, runner, installed, configpath, installer_slug) VALUES ('Mine','mine','wine',1,'mine-1','gog')")
con.commit(); con.close()

check("add with a name and stub -> added", L.add(g1, "My Game: GOTY", "my-game-goty") == "added")
check("add again -> updated, not duplicated", L.add(g1, "My Game: GOTY", "my-game-goty") == "updated")
check("name and stub are remembered per game", L.read_registration(g1) == {"NAME": "My Game: GOTY", "STUB": "my-game-goty"})
check("add with nothing given reuses the remembered ones", L.add(g1) == "updated" and L.read_registration(g1)["STUB"] == "my-game-goty")
check("is_listed", L.is_listed(g1) and not L.is_listed(g2))
L.add(g2)
check("default stub is made from the name", L.read_registration(g2) == {"NAME": "Other", "STUB": "other"})
for bad in ("Bad Stub", "../x", "", "-x"):
    try: L.add(g2, "Other", bad); check(f"bad stub {bad!r} refused", False)
    except L.LutrisError: check(f"bad stub {bad!r} refused", True)
con = sqlite3.connect(db); con.row_factory = sqlite3.Row
rows = con.execute("SELECT * FROM games WHERE installer_slug='wine-quarantine' ORDER BY name").fetchall()
check("one row per wq game", [r["name"] for r in rows] == ["My Game: GOTY", "Other"])
r = rows[0]
check("runs the launcher as a Linux game", r["runner"] == "linux" and r["executable"] == str(g1 / "launch-quarantine.sh")
      and r["installed"] == 1 and r["directory"] == str(g1) and r["slug"] == "my-game-goty")
y = (T / "conf" / "games" / f"{r['configpath']}.yml").read_text()
check("yml points at the launcher", f'exe: "{g1}/launch-quarantine.sh"' in y and y.startswith("game:"))
check("backup of the library written once", (T / "data" / "pga.db.wq-bak").is_file())
check("the user's own game is untouched", tuple(con.execute("SELECT name, runner, configpath FROM games WHERE slug='mine'").fetchone())
      == ("Mine", "wine", "mine-1"))

cfg = r["configpath"]
check("remove -> removed", L.remove(g1) == "removed")
check("remove again -> absent", L.remove(g1) == "absent")
check("its yml is gone, the other game's stays", not (T / "conf" / "games" / f"{cfg}.yml").exists()
      and len(list((T / "conf" / "games").glob("wq-*.yml"))) == 1)
check("user's game still there after removals", con.execute("SELECT count(*) FROM games WHERE slug='mine'").fetchone()[0] == 1)
con.close()

try:
    L.add(T / "q" / "nope"); check("a folder without a launcher is refused", False)
except L.LutrisError:
    check("a folder without a launcher is refused", True)

# the shell hook: WQ_LUTRIS_SYNC=0 must leave Lutris alone; the CLI works end to end
env = dict(os.environ)
p = subprocess.run([sys.executable, str(HERE / "wq_lutris.py"), "add", str(g1), "--name", "Via CLI", "--stub", "via-cli"],
                   env=env, capture_output=True, text=True)
check("CLI add with --name/--stub", p.returncode == 0 and "Added to Lutris" in p.stdout and L.read_registration(g1)["STUB"] == "via-cli")
p = subprocess.run([sys.executable, str(HERE / "wq_lutris.py"), "add", str(g1), "--stub"], env=env, capture_output=True, text=True)
check("CLI refuses a dangling option", p.returncode == 1)
p = subprocess.run([sys.executable, str(HERE / "wq_lutris.py"), "status"], env=env, capture_output=True, text=True)
check("CLI status names the library", str(db) in p.stdout)

# lutris.net search: the URL and the reply parser (no network here)
check("search url", L.search_url(" Hollow Knight & co ") == "https://lutris.net/api/games?search=Hollow+Knight+%26+co")
sample = {"count": 4, "next": None, "results": [
    {"name": "Hollow Knight", "slug": "hollow-knight", "year": 2017, "platforms": [{"name": "Linux"}, {"name": "Windows"}]},
    {"name": "Hollow Knight: Silksong", "slug": "hollow-knight-silksong", "year": None, "platforms": ["Windows"]},
    {"name": "Dup", "slug": "hollow-knight", "year": 1, "platforms": []},
    {"name": "Bad slug", "slug": "Has Space!", "year": 1},
    {"name": "", "slug": "no-name"}]}
import json
got = L.parse_search(json.dumps(sample))
check("parse: keeps good rows, drops repeats, bad slugs and nameless rows", [r["slug"] for r in got] == ["hollow-knight", "hollow-knight-silksong"])
check("parse: name, year and platforms", got[0] == {"name": "Hollow Knight", "slug": "hollow-knight", "year": 2017, "platforms": ["Linux", "Windows"]}
      and got[1]["platforms"] == ["Windows"] and got[1]["year"] == "")
check("parse: junk gives []", L.parse_search(b"<html>") == [] and L.parse_search("{}") == [] and L.parse_search("[1, 2]") == [])
check("parse: at most SEARCH_MAX rows", len(L.parse_search(json.dumps({"results": [{"name": f"g{i}", "slug": f"g{i}"} for i in range(50)]}))) == L.SEARCH_MAX)

# L.search against a local stand-in: success, a 403 that a browser-style agent gets past, other HTTP errors, junk, no server
import http.server, threading
mode = {"m": "ok"}; agents = []
class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        agents.append(self.headers.get("User-Agent", ""))
        m = mode["m"]
        if m == "403first" and len(agents) == 1:
            code, body = 403, b"nope"
        elif m == "404":
            code, body = 404, b"gone"
        elif m == "html":
            code, body = 200, b"<html>captcha</html>"
        elif m == "weird":
            code, body = 200, b'{"detail": "x"}'
        else:
            code, body = 200, json.dumps({"results": [{"name": "Terraria", "slug": "terraria", "year": 2011}]}).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
L.SEARCH_URL = f"http://127.0.0.1:{srv.server_port}/api/games"
check("search: ok", [r["slug"] for r in L.search("terra")] == ["terraria"])
mode["m"] = "403first"; agents.clear()
check("search: a 403 is retried with a browser-style agent", [r["slug"] for r in L.search("terra")] == ["terraria"]
      and len(agents) == 2 and agents[0] != agents[1])
def why(m):
    mode["m"] = m
    try: L.search("terra"); return ""
    except L.LutrisError as e: return str(e)
check("search: HTTP 404 says the code", "HTTP 404" in why("404"))
check("search: a non-JSON page says so", "did not answer with JSON" in why("html"))
check("search: an unknown layout says so", "layout" in why("weird"))
srv.shutdown(); srv.server_close()
check("search: no server -> the reason is named", "refused" in why("ok").lower() or "errno" in why("ok").lower())
rc = subprocess.run([sys.executable, str(HERE / "wq_lutris.py"), "search", "terra"], capture_output=True, text=True)
check("CLI search reports the failure and exits 1", rc.returncode == 1 and rc.stderr.startswith("Lutris:"))

print("\nLUTRIS TESTS " + ("FAILED" if fails else "PASSED"))
sys.exit(1 if fails else 0)

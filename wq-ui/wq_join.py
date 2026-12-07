"""Qt-free helpers for opening Shell / CMD inside the sandbox of a game that is running right now.
The launchers start the game's firejail with --name=<sandbox_name(game)>; join-sandbox.sh joins it by that name."""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

JOIN_SCRIPT = Path(__file__).with_name("join-sandbox.sh")


def sandbox_name(game: str) -> str:
    """Same value as wq_sandbox_name in lib-firejail.sh (test_join.py checks both)."""
    return "wq-" + hashlib.sha1(game.encode()).hexdigest()[:12]


def list_names(text: str) -> dict[str, int]:
    """name -> pid from `firejail --list` (lines are pid:user:name:command; the name is empty without --name,
    so --name=NAME in the command is read too)."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+):[^:]*:([^:]*):(.*)$", line)
        if not m:
            continue
        n = m.group(2).strip()
        if not n:
            m2 = re.search(r"--name=(\S+)", m.group(3))
            n = m2.group(1) if m2 else ""
        if n:
            out.setdefault(n, int(m.group(1)))
    return out


def find(game: str) -> int | None:
    """pid of the running firejail sandbox of `game`, or None (not started yet, already gone, or no firejail)."""
    try:
        r = subprocess.run(["firejail", "--list"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return list_names(r.stdout).get(sandbox_name(game))

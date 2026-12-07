#!/bin/bash
# join-sandbox.sh <sandbox-name> <shell|cmd>
# Opens an interactive shell, or Wine's cmd.exe, INSIDE the sandbox of a game that is running right now
# (wq-ui's Shell / CMD buttons, "inside the running sandbox"). Run it from a terminal emulator.
#
# Host side: firejail --join=NAME runs <launcher root>/_join-inside.sh inside the sandbox (that file is whitelisted into the jail). Same mounts, private
# home/tmp, seccomp filter and capabilities as the game. Inside: it takes the environment of the program the
# sandbox is running (what the game itself sees), then starts shell.sh, or _umu-run-wrapper with cmd.exe.
# It is NOT a descendant of the game's launcher, so monitor.sh does not follow what you start here (files you
# change still show up in the monitor, X-Ray and the report).
# When the game ends, firejail ends everything in its sandbox, this session included.
set -u
self="$(readlink -f "$0")"
QROOT="$(dirname "$(dirname "$self")")"

name="${1:-}"; mode="${2:-}"
[[ "$name" =~ ^wq-[0-9a-f]{12}$ ]] || { echo "usage: join-sandbox.sh wq-<12 hex> shell|cmd" >&2; exit 2; }
case "$mode" in shell|cmd) ;; *) echo "usage: join-sandbox.sh wq-<12 hex> shell|cmd" >&2; exit 2 ;; esac
command -v firejail >/dev/null 2>&1 || { echo "join-sandbox.sh: firejail is not installed" >&2; exit 1; }
# firejail hands the command to a shell as one string, so a path with spaces or quotes would come apart
case "$QROOT" in *[!A-Za-z0-9_./+-]*) echo "join-sandbox.sh: the project path has characters firejail --join cannot pass on: $self" >&2; exit 1 ;; esac
# run it through bash explicitly: no dependence on the exec bit, the shebang or a noexec mount of the launcher folder
exec firejail --quiet --join="$name" /bin/bash "$QROOT/_join-inside.sh" "$mode"

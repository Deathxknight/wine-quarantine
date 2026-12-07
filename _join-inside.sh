#!/bin/bash
# _join-inside.sh <shell|cmd>   (runs INSIDE a game's sandbox; started by wq-ui/join-sandbox.sh via firejail --join)
# Lives at the launcher root, not in wq-ui/: the jail whitelist makes firejail create a bare 0400 placeholder
# folder around a file in a subfolder, so wq-ui/join-sandbox.sh was unreadable there ("Permission denied").
# A file directly in the launcher root (like verify-sandbox.sh) is fine.
# Takes the environment of the program the sandbox is running (what the game itself sees), then starts a bash
# (same behaviour as wq-ui/shell.sh) or Wine's cmd.exe through _umu-run-wrapper.
set -u
self="$(readlink -f "$0")"
QROOT="$(dirname "$self")"
mode="${1:-}"
case "$mode" in shell|cmd) ;; *) echo "_join-inside.sh: unknown mode '$mode'" >&2; exit 2 ;; esac

tgt=""
# lowest pid that is not firejail's own init, not this script and not its parent: the game's program
while IFS= read -r p; do
  [ "$p" -ne "$$" ] && [ "$p" -ne "$PPID" ] || continue
  read -r c < "/proc/$p/comm" 2>/dev/null || continue
  [ "$c" = firejail ] && continue
  tgt="$p"; break
done < <(printf '%s\n' /proc/[0-9]* | sed 's|/proc/||' | sort -n)
if [ -n "$tgt" ] && [ -r "/proc/$tgt/environ" ]; then
  while IFS= read -r -d '' kv; do
    k="${kv%%=*}"
    [[ "$k" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    case "$k" in BASH_*|SHLVL|PWD|OLDPWD|_|UID|EUID|PPID|SHELLOPTS|BASHOPTS|FUNCNEST|ENV|IFS|PS4|PROMPT_COMMAND) continue ;; esac
    export "$k=${kv#*=}"
  done < "/proc/$tgt/environ"
else
  echo "wq: could not read the running game's environment: this session starts with a plain one" >&2
fi
export WQ_SHELL_MODE=live     # after the import above, so the game's own environment can't change it

case "$mode" in
  shell)
    if [ ! -r /dev/tty ] || ! : </dev/tty 2>/dev/null; then
      echo "wq: no terminal to attach to (run it from a terminal emulator)" >&2; exit 1
    fi
    rc="$(mktemp "${TMPDIR:-/tmp}/wq-shell-rc.XXXXXX")" || exit 1
    cat > "$rc" <<'RC'
PS1='[wq-LIVE \u@\h \W]\$ '
echo "wq: LIVE shell: inside the running sandbox. The game is running right now and sees what you change here."
echo "wq: cwd=$PWD  HOME=$HOME  (exit or Ctrl+D to leave)"
RC
    exec bash --noprofile --rcfile "$rc" -i </dev/tty >/dev/tty 2>&1 ;;
  cmd)
    for v in GAMEDIR WINEPREFIX LUTRIS_UMU; do
      [ -n "${!v:-}" ] || { echo "wq: $v is not set in this sandbox: it does not look like a Wine game's" >&2; exit 1; }
    done
    export WQ_WINE_CMD=1
    export PROTON_VERB=run     # umu's default, waitforexitandrun, would wait for the game's wineserver to exit first
    exec /bin/bash "$QROOT/_umu-run-wrapper" "$GAMEDIR/prefix/drive_c/windows/system32/cmd.exe" ;;
esac

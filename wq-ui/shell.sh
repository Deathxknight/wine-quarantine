#!/bin/bash
# shell.sh - run this AS a native wine-quarantine game (EXE=shell.sh, RUNNER=native), from a terminal,
# to get an interactive bash inside the jail. wq-ui's "Shell" button sets that up with a game's profile.
# Everything you type is subject to the same firejail profile, seccomp filter and mounts as the game.
# stdin/stdout are re-attached to the terminal: the launcher feeds the game /dev/null and a log pipe.
if [ ! -r /dev/tty ] || ! : </dev/tty 2>/dev/null; then
  echo "shell.sh: no terminal to attach to (run it from a terminal emulator)" >&2
  exit 1
fi
rc="$(mktemp "${TMPDIR:-/tmp}/wq-shell-rc.XXXXXX")" || exit 1
# WQ_SHELL_MODE=live: joined to a game that is running right now (join-sandbox.sh sets it). Anything else:
# a fresh sandbox, the game is not running (an offline audit of the environment).
if [ "${WQ_SHELL_MODE:-}" = live ]; then
  tag=wq-LIVE; msg="LIVE shell: inside the running sandbox. The game is running right now and sees what you change here."
else
  tag=wq-audit; msg="OFFLINE audit shell: a fresh sandbox with the game's profile. The game is not running."
fi
cat > "$rc" <<RC
PS1='[$tag \\u@\\h \\W]\\\$ '
echo "wq: $msg"
echo "wq: cwd=\$PWD  HOME=\$HOME  (exit or Ctrl+D to leave)"
RC
exec bash --noprofile --rcfile "$rc" -i </dev/tty >/dev/tty 2>&1

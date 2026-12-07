#!/bin/bash
# Shell / CMD "inside the running sandbox": the sandbox name the launchers give a game (bash) matches the one
# wq-ui looks for (python), `firejail --list` is parsed, and join-sandbox.sh validates its arguments, joins by
# name, and _join-inside.sh (launcher root, whitelisted into the jail) starts a shell or _umu-run-wrapper with cmd.exe. A stub firejail stands in
# (nothing here needs a real sandbox).
#   bash wq-ui/test_join.sh
set -u
SRC="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "FAIL: $1"; [ -n "${2:-}" ] && echo "      $2"; }

# names agree, odd folder names included
for g in "Hollow Knight" "a" "Ünïcode ≠ game" "it's \"quoted\""; do
  b="$(bash -c 'source "$1/lib-firejail.sh" 2>/dev/null; wq_sandbox_name "$2"' _ "$SRC" "$g")"
  p="$(cd "$SRC/wq-ui" && python3 -c 'import sys, wq_join; print(wq_join.sandbox_name(sys.argv[1]))' "$g")"
  [ "$b" = "$p" ] && [[ "$b" =~ ^wq-[0-9a-f]{12}$ ]] && ok || bad "name differs for '$g'" "bash=$b python=$p"
done

# firejail --list parsing: named, name only in the command, old format without a name, junk
out="$(cd "$SRC/wq-ui" && python3 - <<'PY'
import wq_join
d = wq_join.list_names("1234:me:wq-aaaaaaaaaaaa:firejail --name=wq-aaaaaaaaaaaa x\n55:me::firejail --name=wq-bbbbbbbbbbbb foo\n77:me:firejail firefox\nnot a line\n")
print(sorted(d.items()))
PY
)"
[ "$out" = "[('wq-aaaaaaaaaaaa', 1234), ('wq-bbbbbbbbbbbb', 55)]" ] && ok || bad "firejail --list parsing" "$out"

# the launchers name the game's sandbox
grep -q 'firejail --name="$(wq_sandbox_name "$GAMENAME")"' "$SRC/_launch-core.sh" && ok || bad "_launch-core.sh does not name the game's sandbox"
grep -q 'firejail --name="$(wq_sandbox_name "$GAMENAME")"' "$SRC/wq-ui/_launch-native.sh" && ok || bad "_launch-native.sh does not name the game's sandbox"

# a project copy with a stub firejail and a stub _umu-run-wrapper
P="$T/proj"; mkdir -p "$P/wq-ui" "$T/bin"
cp "$SRC/wq-ui/join-sandbox.sh" "$P/wq-ui/"; chmod +x "$P/wq-ui/join-sandbox.sh"
cp "$SRC/_join-inside.sh" "$P/"; chmod +x "$P/_join-inside.sh"
I="$P/_join-inside.sh"
printf '#!/bin/bash\necho "UMU-WRAPPER $* WQ_WINE_CMD=${WQ_WINE_CMD:-} PROTON_VERB=${PROTON_VERB:-}"\n' > "$P/_umu-run-wrapper"; chmod +x "$P/_umu-run-wrapper"
printf '#!/bin/bash\necho "FIREJAIL $*"\n' > "$T/bin/firejail"; chmod +x "$T/bin/firejail"
J="$P/wq-ui/join-sandbox.sh"; NAME="wq-0123456789ab"

"$J" >/dev/null 2>&1; [ $? -eq 2 ] && ok || bad "no arguments is a usage error"
PATH="$T/bin:$PATH" "$J" "../x" shell >/dev/null 2>&1; [ $? -eq 2 ] && ok || bad "a sandbox name that is not wq-<12 hex> is refused"
PATH="$T/bin:$PATH" "$J" "$NAME" bash >/dev/null 2>&1; [ $? -eq 2 ] && ok || bad "an unknown mode is refused"
out="$(PATH="$T/bin:$PATH" "$J" "$NAME" shell 2>&1)"
[ "$out" = "FIREJAIL --quiet --join=$NAME /bin/bash $P/_join-inside.sh shell" ] && ok || bad "host side joins by name and runs the in-jail script from the launcher root" "$out"
mkdir -p "$T/my dir/wq-ui"; cp "$J" "$T/my dir/wq-ui/"; cp "$P/_join-inside.sh" "$T/my dir/"
PATH="$T/bin:$PATH" "$T/my dir/wq-ui/join-sandbox.sh" "$NAME" shell >/dev/null 2>&1; [ $? -eq 1 ] && ok || bad "a project path with a space is refused (firejail would split it)"

# inside, CMD mode: needs the Wine variables, then runs the wrapper with cmd.exe, in run mode, in CMD mode
out="$(env -u GAMEDIR -u WINEPREFIX -u LUTRIS_UMU "$I" cmd 2>&1)"; rc=$?
{ [ $rc -eq 1 ] && [[ "$out" == *"does not look like a Wine game's"* ]]; } && ok || bad "CMD without the Wine variables is refused" "rc=$rc $out"
out="$(env GAMEDIR=/g WINEPREFIX=/g/prefix LUTRIS_UMU=/u "$I" cmd 2>&1)"
[[ "$out" == *"UMU-WRAPPER /g/prefix/drive_c/windows/system32/cmd.exe WQ_WINE_CMD=1 PROTON_VERB=run" ]] && ok || bad "CMD runs the wrapper with the prefix's cmd.exe" "$out"
out="$("$I" nonsense 2>&1)"; [ $? -eq 2 ] && ok || bad "an unknown inside mode is refused"

# the in-jail script is whitelisted from the launcher ROOT (a file in a subfolder is unreadable in the jail)
grep -q '_join-inside.sh' "$SRC/config.sh" && grep -q '_join-inside.sh' "$SRC/wq-ui/_launch-native.sh" && echo ok >/dev/null || { echo "FAIL: _join-inside.sh is not whitelisted by both launchers"; FAIL=$((FAIL+1)); }

echo "test_join: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]

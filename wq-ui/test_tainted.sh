#!/bin/bash
# TAINTED verdict in summarize-run.sh: a run that flags nothing is TAINTED, not CLEAN, once the game was flagged before.
set -u
SRC="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); }
fail() { FAIL=$((FAIL+1)); echo "FAIL: $1"; [ -n "${2:-}" ] && echo "      $2"; }
has()  { grep -qE -- "$2" <<< "$3" && ok || fail "$1" "no match for /$2/ in: $(head -c 300 <<< "$3")"; }
hasnt(){ grep -qE -- "$2" <<< "$3" && fail "$1" "unexpected /$2/" || ok; }
G="$T/game1"; mkdir -p "$G/logs"
sum() { "$SRC/summarize-run.sh" "$G" "$G/logs/a.log" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'; }
CLEANLOG='[2026-11-28 10:00:00] [INFO] Game process ended.'

echo "$CLEANLOG" > "$G/logs/a.log"
out="$(sum)"; has "no history: CLEAN" 'VERDICT: CLEAN' "$out"; [ ! -e "$G/logs/.tainted" ] && ok || fail "clean run must not taint"

# a scan that could not run is a tool problem, not a finding
printf '%s\n[2026-11-28 10:00:01] [ALERT] YARA scan is switched on but cannot run: yara missing\n[2026-11-28 10:00:01] [ALERT] Launch refused by the pre-launch scan.\n' "$CLEANLOG" > "$G/logs/a.log"
out="$(sum)"; [ ! -e "$G/logs/.tainted" ] && ok || fail "'cannot run' alerts must not taint"

# a real finding: REVIEW NEEDED, and the game is marked
printf '%s\n[2026-11-28 10:00:02] [ALERT] Executable written to startup folder: C:\\Users\\x\\evil.exe\n' "$CLEANLOG" > "$G/logs/a.log"
out="$(sum)"; has "finding: REVIEW NEEDED" 'VERDICT: REVIEW NEEDED' "$out"
[ -s "$G/logs/.tainted" ] && ok || fail "a finding must write logs/.tainted"
has "marker names the reason" 'evil\.exe' "$(cat "$G/logs/.tainted")"
first="$(sed -n 1p "$G/logs/.tainted")"

# next run flags nothing: TAINTED, not CLEAN
echo "$CLEANLOG" > "$G/logs/a.log"
out="$(sum)"; has "later clean run is TAINTED" 'VERDICT: TAINTED' "$out"; hasnt "...not CLEAN" 'VERDICT: CLEAN' "$out"
has "...and says why and how to clear it" 'evil\.exe.*(Clear taint|delete)' "$out"
# a second finding does not move the first-flagged date
printf '%s\n[2026-11-28 10:00:03] [ALERT] Something else sketchy\n' "$CLEANLOG" > "$G/logs/a.log"; sum >/dev/null
eq1="$(sed -n 1p "$G/logs/.tainted")"; [ "$first" = "$eq1" ] && ok || fail "marker keeps the first flagged time"

# notes only: the verdict stays 'OK, minor notes', with a TAINTED line
printf '%s\n[2026-11-28 10:00:04] [WARN] Something mild\n' "$CLEANLOG" > "$G/logs/a.log"
out="$(sum)"; has "notes run keeps its verdict" 'VERDICT: OK, minor notes' "$out"; has "...and mentions the taint" 'TAINTED.*flagged before' "$out"

# cleared: CLEAN again
rm -f "$G/logs/.tainted"; echo "$CLEANLOG" > "$G/logs/a.log"
out="$(sum)"; has "after clearing: CLEAN" 'VERDICT: CLEAN' "$out"

# a sandbox leak taints too
printf 'wq: SANDBOX LEAK: control socket visible: /run/docker.sock\n' > "$G/logs/launch-20261128-100000.log"
out="$(sum)"; has "leak verdict" 'VERDICT: SANDBOX LEAK' "$out"; has "leak writes the marker" 'leak' "$(cat "$G/logs/.tainted" 2>/dev/null)"
rm -f "$G/logs/launch-"*.log "$G/logs/.tainted"

# colours: the terminal filter paints TAINTED like the other amber verdicts
printf 'VERDICT: TAINTED — x\n' | WQ_FORCE_COLOR=1 "$SRC/wq-colorize" | grep -q $'\x1b\\[1;33mTAINTED' && ok || fail "wq-colorize paints TAINTED amber"

echo; echo "$PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]

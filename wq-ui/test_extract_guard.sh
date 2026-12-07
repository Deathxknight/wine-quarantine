#!/bin/bash
# Tests for the extraction size guard (lib-extract.sh: wq_extract_guard / wq_run_guarded / wq_xrun).
# No firejail needed: the guard is tested through WQ_EXTRACT_SANDBOX=0 on a small "bomb" shell loop.
SRC="$(cd "$(dirname "$0")/.." && pwd)"
pass=0 fail=0
ok()  { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }
eq()  { if [ "$2" = "$3" ]; then ok; else bad "$1 (got '$2', want '$3')"; fi; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export WQ_EXTRACT_SANDBOX=0 WQ_EXTRACT_GUARD_INTERVAL=1
. "$SRC/lib-extract.sh" 2>/dev/null

echo "== a normal extraction is left alone"
mkdir "$T/a"
wq_xrun "$T/a" bash -c 'echo hi > "$1/f"; sleep 2' _ "$T/a" 2>/dev/null; rc=$?
eq "exit status passes through" "$rc" 0
eq "file written" "$(cat "$T/a/f" 2>/dev/null)" hi

echo "== a failing extractor keeps its own status"
mkdir "$T/b"
wq_xrun "$T/b" bash -c 'exit 7' 2>/dev/null; rc=$?
eq "status 7 passes through" "$rc" 7

echo "== a bomb is stopped at the size cap"
mkdir "$T/c"
# endless writer: 1 MB per round into the destination
BOMB='echo $$ > "$1/.pid"; i=0; while :; do head -c 1048576 /dev/zero > "$1/chunk$i"; i=$((i+1)); sleep 0.1; done'
# the real guard is exercised below through the free-space limit, which can be forced past any disk
free_gb="$(df -Pk "$T" | awk 'NR==2{print int($4/1048576)}')"
WQ_EXTRACT_MAX_GB=0 WQ_EXTRACT_MIN_FREE_GB=$((free_gb + 50)) \
  wq_xrun "$T/c" bash -c "$BOMB" _ "$T/c" 2>"$T/c.err"; rc=$?
eq "guard returns 98" "$rc" 98
grep -q "unpacking stopped" "$T/c.err"; eq "message printed" "$?" 0
grep -q "WQ_EXTRACT_MIN_FREE_GB" "$T/c.err"; eq "names the setting that stopped it" "$?" 0
n="$(ls "$T/c" | wc -l)"
[ "$n" -lt 30 ]; eq "the writer was killed quickly (wrote $n chunks)" "$?" 0
sleep 1
if kill -0 "$(cat "$T/c/.pid")" 2>/dev/null; then left=1; else left=0; fi
eq "no writer left running" "$left" 0

echo "== the size cap itself (GB math) triggers"
mkdir "$T/d"
# 3 MB is far below 1 GB, so force the comparison by lowering the divisor: run with a fake du
du() { if [ "$1" = -sk ]; then echo $((5 * 1024 * 1024 + 1)); else command du "$@"; fi; }
export -f du
WQ_EXTRACT_MAX_GB=4 WQ_EXTRACT_MIN_FREE_GB=0 \
  wq_xrun "$T/d" bash -c 'sleep 30' 2>"$T/d.err"; rc=$?
unset -f du
eq "cap: returns 98" "$rc" 98
grep -q "WQ_EXTRACT_MAX_GB" "$T/d.err"; eq "cap: names the setting" "$?" 0

echo "== TERM reaches the extractor (Ctrl-C and the GUI's Stop button)"
mkdir "$T/e"
( wq_xrun "$T/e" bash -c 'echo $$ > "$1/.pid"; exec sleep 30' _ "$T/e" 2>/dev/null; echo "rc=$?" > "$T/e.rc" ) &
sub=$!
sleep 1.5
epid="$(cat "$T/e/.pid" 2>/dev/null)"
kill -TERM "$sub" 2>/dev/null
sleep 2.5
if [ -n "$epid" ] && ! kill -0 "$epid" 2>/dev/null; then left=0; else left=1; fi
eq "extractor was stopped" "$left" 0

echo "== both limits off: no guard process, command just runs"
mkdir "$T/f"
WQ_EXTRACT_MAX_GB=0 WQ_EXTRACT_MIN_FREE_GB=0 wq_xrun "$T/f" bash -c 'echo x > "$1/f"' _ "$T/f" 2>/dev/null; rc=$?
eq "runs" "$rc" 0
eq "wrote" "$(cat "$T/f/f")" x

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]

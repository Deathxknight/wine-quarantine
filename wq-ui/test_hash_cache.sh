#!/bin/bash
# Tests the YARA and capa hash caches (<game>/.yara-cache, .capa-cache). Stub yara / capa, no real tools needed.
#   bash wq-ui/test_hash_cache.sh
set -u
unset WQ_PRESCAN WQ_PRESCAN_ALLOW
SRC="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); }; fail(){ FAIL=$((FAIL+1)); echo "FAIL: $1 ${2:-}"; }
eq(){ [ "$2" = "$3" ] && ok || fail "$1" "expected [$2] got [$3]"; }
Q="$T/q"; mkdir -p "$Q"; . "$(dirname "$(readlink -f "$0")")/test_lib.sh"; wq_copy_src "$SRC" "$Q" 2>/dev/null
ST="$T/bin"; mkdir -p "$ST"
cat > "$ST/yara" <<'EOS'
#!/bin/bash
[ "${1:-}" = "--version" ] && { echo "4.5.0-stub"; exit 0; }
d="$(dirname "$0")"; list="${@: -1}"; echo run >> "$d/runs.log"
[ -f "$d/slow" ] && sleep "$(cat "$d/slow")"
while IFS= read -r f; do
  echo "$f" >> "$d/seen.log"
  case "$f" in *unreadable*) echo "error scanning $f: could not open file" >&2; continue;; esac
  grep -q EVIL "$f" 2>/dev/null && echo "EvilRule $f"
done < "$list"
[ -s "$d/errs" ] && exit 1
exit 0
EOS
cat > "$ST/yarac" <<'EOS'
#!/bin/bash
[ "${1:-}" = "-v" ] && { echo "4.5.0-stub"; exit 0; }
: > "${@: -1}"
EOS
chmod +x "$ST"/*; RULES="$T/rules"; mkdir -p "$RULES"; echo 'rule EvilRule { condition: true }' > "$RULES/e.yar"

G="$Q/Y"; mkdir -p "$G/game" "$G/logs" "$G/prefix"; printf 'EXE=a.exe\n' > "$G/game.conf"
for i in $(seq 1 20); do head -c $((i * 300)) /dev/zero > "$G/game/f$i.bin"; done
echo EVIL > "$G/game/evil file.bin"
yara_go(){   # <extra env...>: one manual scan; sets OUT, SEEN (distinct files yara was given), RUNS
  rm -f "$ST/seen.log" "$ST/runs.log"; touch "$ST/seen.log" "$ST/runs.log"
  OUT="$(env PATH="$ST:$PATH" YARA_RULES="$RULES" YARA_SANDBOX=0 YARA_PROGRESS_CHUNKS=3 "$@" "$Q/wq-yara.sh" Y --when manual 2>&1 | sed 's/\x1b\[[0-9;]*m//g')"
  SEEN="$(sort -u "$ST/seen.log" | wc -l)"; RUNS="$(wc -l < "$ST/runs.log")"
}
nmatch(){ grep -c 'EvilRule matched game/evil file.bin' <<< "$OUT"; }

# --- YARA
yara_go;                 eq "yara 1: every file scanned" 21 "$SEEN"; eq "yara 1: match reported" 1 "$(nmatch)"
eq "yara 1: 21 cache lines" 21 "$(wc -l < "$G/.yara-cache")"
yara_go;                 eq "yara 2: nothing rescanned" 0 "$SEEN"; eq "yara 2: yara not started" 0 "$RUNS"; eq "yara 2: same match from cache" 1 "$(nmatch)"
grep -q 'reused from the hash cache' <<< "$OUT" && ok || fail "yara 2: says so" "$OUT"
grep -q ' 1 suspicious' <<< "$OUT" && ok || fail "yara 2: match counted once, not twice" "$(grep suspicious <<< "$OUT")"
echo "EVIL but a different file" > "$G/game/second.bin"; yara_go
eq "yara 3: only the new file scanned" 1 "$SEEN"; eq "yara 3: new + cached match" 1 "$(nmatch)"; grep -q 'second.bin' <<< "$OUT" && ok || fail "yara 3: new match reported"
echo changed >> "$G/game/f3.bin"; yara_go; eq "yara 4: one changed file rescanned" 1 "$SEEN"
echo 'rule Other { condition: false }' >> "$RULES/e.yar"; yara_go
eq "yara 5: new rules, everything rescanned" 22 "$SEEN"; eq "yara 5: match still reported" 1 "$(nmatch)"
yara_go YARA_HASH_CACHE=0; eq "yara 6: cache off scans all" 22 "$SEEN"
# a yara-ignore'd rule stays out of the report, from the cache as well
echo EvilRule > "$Q/yara-ignore.local.txt"; yara_go; eq "yara 7: ignored rule not reported from cache" 0 "$(nmatch)"; rm -f "$Q/yara-ignore.local.txt"
# a file yara could not open is not remembered as clean
: > "$G/game/unreadable.bin"; rm -f "$G/.yara-cache"; yara_go; yara_go
eq "yara 8: unopenable file tried again" 1 "$(grep -c unreadable "$ST/seen.log")"
# a scan that does not finish stores nothing
rm -f "$G/.yara-cache" "$G/game/unreadable.bin"; echo 30 > "$ST/slow"; yara_go YARA_TIMEOUT=2; rm -f "$ST/slow"
[ -s "$G/.yara-cache" ] && fail "yara 9: time-out stored results" || ok
# garbage in the cache is ignored
printf 'garbage\n\t\t\nzz\tzz\tEvil Rule;rm -rf\n' > "$G/.yara-cache"; yara_go; eq "yara 10: garbage cache -> full scan" 22 "$SEEN"; eq "yara 10: match reported" 1 "$(nmatch)"
[ -z "$(ls -A "$G/logs" | grep -E '^\.yara-list')" ] && ok || fail "yara: temp files left"

# --- capa
python3 - "$Q/C" <<'PY'
import struct, sys, os
g = sys.argv[1]; os.makedirs(g + "/game", exist_ok=True); os.makedirs(g + "/logs", exist_ok=True)
def pe(tag):
    dos = bytearray(64); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3C, 64)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x14c, 1, 0, 0, 0, 96, 0x102)
    sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    return (bytes(dos) + coff + bytes(96) + sec).ljust(0x200, b"\0") + bytes([tag]) * 0x200
for n, t in (("start.exe", 1), ("b.exe", 2), ("c.dll", 3)): open(g + "/game/" + n, "wb").write(pe(t))
PY
C="$Q/C"; printf 'EXE=start.exe\nYARA_SCAN=0\nCLAM_SCAN=0\n' > "$C/game.conf"
cat > "$T/capa" <<'EOS'
#!/bin/bash
echo "$*" >> "$(dirname "$0")/capa.calls"; sleep "${FAKE_CAPA_SLEEP:-0}"
echo '{"rules":{"hash data":{"meta":{"namespace":"data-manipulation/hashing"}}}}'
EOS
chmod +x "$T/capa"
capa_go(){ : > "$T/capa.calls"; OUT="$(env PRESCAN_CAPA_BIN="$T/capa" PRESCAN_DIE=0 PRESCAN_SANDBOX=0 "$@" "$Q/wq-prescan.sh" C --alertlog "$C/logs/a.log" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')"; CALLS="$(wc -l < "$T/capa.calls")"; }
capa_go;   eq "capa 1: all three run" 3 "$CALLS"; eq "capa 1: 3 cache lines" 3 "$(wc -l < "$C/.capa-cache")"
capa_go;   eq "capa 2: nothing re-run" 0 "$CALLS"; grep -q 'answered from the hash cache' <<< "$OUT" && ok || fail "capa 2: says so" "$OUT"
grep -q 'analysed 3 PE file(s)' <<< "$OUT" && ok || fail "capa 2: still 3 analysed"
head -c 600 /dev/urandom | base64 | head -c 400 >> "$C/game/b.exe" 2>/dev/null; capa_go; eq "capa 3: only the changed file re-run" 1 "$CALLS"
capa_go CAPA_HASH_CACHE=0; eq "capa 4: cache off runs all" 3 "$CALLS"
# a file that timed out is remembered, and retried only with a longer limit
rm -f "$C/.capa-cache"; capa_go FAKE_CAPA_SLEEP=5 PRESCAN_CAPA_TIMEOUT=1 PRESCAN_EXTERNAL_BUDGET=30
eq "capa 5: timeouts happened" 3 "$CALLS"; grep -q ' timeout 1 ' "$C/.capa-cache" 2>/dev/null || grep -qP '\ttimeout\t1\t' "$C/.capa-cache" && ok || fail "capa 5: timeout stored"
capa_go FAKE_CAPA_SLEEP=5 PRESCAN_CAPA_TIMEOUT=1 PRESCAN_EXTERNAL_BUDGET=30; eq "capa 6: same limit, not retried" 0 "$CALLS"
capa_go PRESCAN_CAPA_TIMEOUT=10 PRESCAN_EXTERNAL_BUDGET=60; eq "capa 7: longer limit, retried" 3 "$CALLS"
# a changed capa binary (other version) invalidates everything
echo "# new version" >> "$T/capa"; capa_go; eq "capa 8: new capa -> re-run" 3 "$CALLS"
# garbage / hostile cache content cannot break or fake anything
printf 'garbage\n%s\t%s\tok\t0\t{"x":1}\n' "$(printf 'a%.0s' $(seq 64))" "$(printf 'b%.0s' $(seq 32))" > "$C/.capa-cache"; capa_go
eq "capa 9: garbage cache ignored, all run" 3 "$CALLS"
[ -e "$C/logs/.scan-progress" ] && fail "capa: status left" || ok

echo "$PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]

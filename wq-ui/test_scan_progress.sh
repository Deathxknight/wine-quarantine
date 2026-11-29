#!/bin/bash
# Tests the scan progress reporting: wq_progress (config.sh), the chunked scan in wq-yara.sh, and the relay in wq-prescan.sh.
# Stub yara / capa, no real tools needed.   bash wq-ui/test_scan_progress.sh
set -u
# these tests count analyzer runs and use identical fake files: the hash caches (test_hash_cache.sh) would answer them
export PRESCAN_CAPA_CACHE=0 CAPA_HASH_CACHE=0 YARA_HASH_CACHE=0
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
list="${@: -1}"; echo "$list" >> "$(dirname "$0")/calls.log"
while IFS= read -r f; do echo "$f" >> "$(dirname "$0")/seen.log"; grep -q EVIL "$f" 2>/dev/null && echo "EvilRule $f"; done < "$list"
exit 0
EOS
cat > "$ST/yarac" <<'EOS'
#!/bin/bash
[ "${1:-}" = "-v" ] && { echo "4.5.0-stub"; exit 0; }
: > "${@: -1}"
EOS
chmod +x "$ST"/*
RULES="$T/rules"; mkdir -p "$RULES"; echo 'rule EvilRule { condition: true }' > "$RULES/e.yar"

# 1. wq_progress: format, cleaning, end
mkdir -p "$T/L"
( . "$Q/config.sh"; wq_progress "$T/L" capa 2 5 $'a\tb\x1b[31m\nc.exe' 100 120; ) >/dev/null 2>&1
line="$(cat "$T/L/.scan-progress")"; IFS=$'\t' read -ra F <<< "$line"
eq "9 fields" 9 "${#F[@]}"; eq "version" v1 "${F[0]}"; eq "phase" capa "${F[1]}"; eq "done/total" "2/5" "${F[2]}/${F[3]}"
case "${F[4]}" in *$'\x1b'*|*$'\t'*) fail "label not cleaned";; *) ok;; esac
( . "$Q/config.sh"; wq_progress "$T/L" yara "x;rm" -3 "" abc; ) >/dev/null 2>&1
IFS=$'\t' read -ra F <<< "$(cat "$T/L/.scan-progress")"; eq "bad numbers -> 0" "0/0/0" "${F[2]}/${F[3]}/${F[7]}"; eq "empty label" "-" "${F[4]}"
( . "$Q/config.sh"; wq_progress_end "$T/L"; ); [ -e "$T/L/.scan-progress" ] && fail "end removes file" || ok

# 2. yara: chunked, every file exactly once, files with spaces, temp files and status removed, same verdict
mkdir -p "$Q/Y/game" "$Q/Y/logs" "$Q/Y/prefix"; printf 'EXE=a.exe\n' > "$Q/Y/game.conf"
for i in $(seq 1 30); do head -c $((i * 500)) /dev/zero > "$Q/Y/game/f$i.bin"; done
echo EVIL > "$Q/Y/game/evil file.bin"
out="$(env PATH="$ST:$PATH" YARA_RULES="$RULES" YARA_SANDBOX=0 YARA_PROGRESS_CHUNKS=5 "$Q/wq-yara.sh" Y --when manual 2>&1 | sed 's/\x1b\[[0-9;]*m//g')"
eq "chunked: more than one yara run" 1 "$([ "$(wc -l < "$ST/calls.log")" -gt 1 ] && echo 1 || echo 0)"
eq "chunked: 31 files seen" 31 "$(sort -u "$ST/seen.log" | wc -l)"; eq "chunked: none twice" 31 "$(wc -l < "$ST/seen.log")"
grep -q 'EvilRule matched game/evil file.bin' <<< "$out" && ok || fail "match still reported" "$out"
[ -z "$(ls -A "$Q/Y/logs" | grep -E '^\.(yara-list|scan-progress)')" ] && ok || fail "temp files left" "$(ls -A "$Q/Y/logs")"

# 3. YARA_PROGRESS_CHUNKS=1: one run, as before
rm -f "$ST/calls.log" "$ST/seen.log"
env PATH="$ST:$PATH" YARA_RULES="$RULES" YARA_SANDBOX=0 YARA_PROGRESS_CHUNKS=1 "$Q/wq-yara.sh" Y --when manual >/dev/null 2>&1
eq "CHUNKS=1: one run" 1 "$(wc -l < "$ST/calls.log")"

# 4. prescan relays capa progress: a log line per file, status file while running and gone afterwards
python3 - "$Q/G" <<'PY'
import struct, sys, os
g = sys.argv[1]; os.makedirs(g + "/game", exist_ok=True); os.makedirs(g + "/logs", exist_ok=True)
dos = bytearray(64); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3C, 64)
coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x14c, 1, 0, 0, 0, 96, 0x102)
sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
body = (bytes(dos) + coff + bytes(96) + sec).ljust(0x200, b"\0") + b"\x90" * 0x200
for n in ("start.exe", "b.exe"): open(g + "/game/" + n, "wb").write(body)
open(g + ".conf", "w").write("")
PY
printf 'EXE=start.exe\nYARA_SCAN=0\nCLAM_SCAN=0\n' > "$Q/G/game.conf"
printf '#!/bin/bash\nsleep 2\necho "{\\"rules\\":{}}"\n' > "$T/capa"; chmod +x "$T/capa"
( PRESCAN_CAPA_BIN="$T/capa" PRESCAN_DIE=0 PRESCAN_SANDBOX=0 "$Q/wq-prescan.sh" G --alertlog "$Q/G/logs/a.log" >/dev/null 2>&1 ) &
seen=0; for i in 1 2 3 4 5 6; do sleep 1; grep -q "$(printf 'v1\tcapa')" "$Q/G/logs/.scan-progress" 2>/dev/null && seen=1; done; wait
eq "status file seen while capa ran" 1 "$seen"
eq "one log line per file" 2 "$(grep -c 'Scan progress: capa:' "$Q/G/logs/a.log")"
[ -e "$Q/G/logs/.scan-progress" ] && fail "status left behind after prescan" || ok

echo "$PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]

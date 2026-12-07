#!/bin/bash
# lib-bait.sh: planting, symlink safety, the sweep, and the live watch (with a stand-in for inotifywait).
#   bash wq-ui/test_bait.sh
set -u
SRC="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); }
fail() { FAIL=$((FAIL+1)); echo "FAIL: $1"; [ -n "${2:-}" ] && echo "      $2"; }
check() { if eval "$2"; then ok; else fail "$1" "$2"; fi; }

read_game_conf() { :; }                       # lib falls back to this when wq-ui's profile is not loaded
# shellcheck source=/dev/null
. "$SRC/lib-bait.sh"

# ---- Windows prefix -------------------------------------------------------------------------------------------
G="$T/Game"; mkdir -p "$G/prefix/drive_c/users/steamuser" "$G/logs"
wq_bait_plant "$G" wine >/dev/null
M="$G/.wq-bait"
check "manifest written"                 '[ -s "$M" ]'
nf=$(grep -c '^F' "$M"); check "many files planted ($nf)"  '[ "$nf" -ge 40 ]'
U="$G/prefix/drive_c/users/steamuser"
check "Chrome Login Data exists"         '[ -f "$U/AppData/Local/Google/Chrome/User Data/Default/Login Data" ]'
check "Steam decoy goes under drive_c"   '[ -f "$G/prefix/drive_c/Program Files (x86)/Steam/config/loginusers.vdf" ]'
check "ssh key looks like a key"         'head -1 "$U/.ssh/id_ed25519" | grep -q "BEGIN OPENSSH PRIVATE KEY"'
check "ssh key is mode 600"              '[ "$(stat -c %a "$U/.ssh/id_ed25519")" = 600 ]'
if command -v python3 >/dev/null; then
  check "Login Data is a real SQLite db" 'python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute(\"select count(*) from logins\").fetchone()[0])" "$U/AppData/Local/Google/Chrome/User Data/Default/Login Data" | grep -qx 8'
fi
check "no path escapes the game folder"  '! awk -F"\t" "\$1==\"F\"{print \$3}" "$M" | grep -q "^/\|\.\./"'

# idempotent: a second plant keeps the same bytes
s1="$(sha256sum "$U/.aws/credentials")"; wq_bait_plant "$G" wine >/dev/null
check "second plant keeps content"       '[ "$s1" = "$(sha256sum "$U/.aws/credentials")" ]'

# a deleted decoy is put back; an edited one too
rm -f "$U/.npmrc"; echo tampered > "$U/.aws/credentials"; wq_bait_plant "$G" wine >/dev/null
check "deleted decoy restored"           '[ -f "$U/.npmrc" ]'
check "edited decoy restored"            '! grep -q tampered "$U/.aws/credentials"'

# a symlink planted by the "game" must not be followed
OUT="$T/outside"; mkdir "$OUT"
rm -rf "$U/.ssh"; ln -s "$OUT" "$U/.ssh"; wq_bait_plant "$G" wine >/dev/null
check "nothing written through a symlinked folder" '[ -z "$(ls -A "$OUT")" ]'
rm -f "$U/.ssh"; rm -f "$U/.docker/config.json"; mkdir -p "$U/.docker"; ln -s "$OUT/victim" "$U/.docker/config.json"
wq_bait_plant "$G" wine >/dev/null
check "symlinked decoy replaced, target untouched" '[ ! -e "$OUT/victim" ] && [ -f "$U/.docker/config.json" ] && [ ! -L "$U/.docker/config.json" ]'

# BAIT_SKIP and BAIT=0
G2="$T/Skip"; mkdir -p "$G2/prefix/drive_c/users/steamuser"
_bait_get() { case "$2" in BAIT_SKIP) echo "wallet,games,docs" ;; *) echo "$3" ;; esac; }
wq_bait_plant "$G2" wine >/dev/null
check "BAIT_SKIP leaves groups out"      '! grep -q "Exodus\|loginusers\|/Desktop/\|Passwords.kdbx" "$G2/.wq-bait" && grep -q "Login Data" "$G2/.wq-bait"'
_bait_get() { case "$2" in BAIT) echo 0 ;; *) echo "$3" ;; esac; }
G3="$T/Off"; mkdir -p "$G3/prefix/drive_c/users/steamuser"; wq_bait_plant "$G3" wine >/dev/null
check "BAIT=0 plants nothing"            '[ ! -e "$G3/.wq-bait" ]'
unset -f _bait_get; . "$SRC/lib-bait.sh"

G4="$T/_sandbox-test"; mkdir -p "$G4/home"; WQ_MONITOR_HOME="$G4/home" wq_bait_plant "$G4" native >/dev/null
check "probe folders are skipped"        '[ ! -e "$G4/.wq-bait" ]'

# ---- native: only a private home ------------------------------------------------------------------------------
N="$T/Nat"; mkdir -p "$N/home" "$N/logs"
WQ_MONITOR_PRIVATE=0 WQ_MONITOR_HOME="$T/realhome" wq_bait_plant "$N" native >/dev/null
check "exposed real home is never touched" '[ ! -e "$T/realhome" ] && [ ! -e "$N/.wq-bait" ]'
WQ_MONITOR_PRIVATE=1 WQ_MONITOR_HOME="$N/home" wq_bait_plant "$N" native >/dev/null
check "native decoys in the private home" '[ -f "$N/home/.ssh/id_ed25519" ] && [ -f "$N/home/.config/google-chrome/Default/Login Data" ]'
check "home .config not treated as bait folder" '! grep -P "^D\t[a-z]+\t(home)\$|home/\.config\$" "$N/.wq-bait"'

# ---- sweep (atime / hash) -------------------------------------------------------------------------------------
LOG="$T/log"; : > "$LOG"
log() { printf '%s|%s\n' "$1" "$2" >> "$LOG"; }
GAMEDIR="$N"; FIREJAIL_PID=$$; BAIT_ATIME=1
wq_bait_arm "$N"
: > "$N/logs/.bait-reported"; : > "$LOG"; wq_bait_sweep
check "untouched run: no alert"          '! grep -q "^ALERT" "$LOG" && grep -q "no bait file was touched" "$LOG"'

wq_bait_arm "$N"; : > "$LOG"
touch -a -d now "$N/home/.aws/credentials"        # what a read does to atime
: > "$N/logs/.bait-reported"; wq_bait_sweep
check "read found by access time"        'grep -q "^ALERT|Bait file read during the run.*\.aws/credentials" "$LOG"'

wq_bait_arm "$N"; : > "$LOG"; echo x >> "$N/home/.npmrc"; : > "$N/logs/.bait-reported"; wq_bait_sweep
check "edit found by hash"               'grep -q "^ALERT|Bait file modified during the run.*\.npmrc" "$LOG"'

wq_bait_arm "$N"; : > "$LOG"; rm -f "$N/home/.kube/config"; : > "$N/logs/.bait-reported"; wq_bait_sweep
check "delete found"                     'grep -q "^ALERT|Bait file deleted during the run.*\.kube/config" "$LOG"'

wq_bait_plant "$N" native >/dev/null 2>&1 || true; WQ_MONITOR_PRIVATE=1 WQ_MONITOR_HOME="$N/home" wq_bait_plant "$N" native >/dev/null
wq_bait_arm "$N"; : > "$LOG"; touch -a -d now "$N/home/.ssh/id_ed25519"
printf '%s\n' "$N/home/.ssh/id_ed25519" > "$N/logs/.bait-reported"; wq_bait_sweep
check "already reported live: not repeated" '! grep -q "id_ed25519" "$LOG"'

# ---- live watch with a stand-in inotifywait --------------------------------------------------------------------
mkdir -p "$T/bin"
cat > "$T/bin/inotifywait" <<'SH'
#!/bin/bash
# prints the events listed in $FAKE_EVENTS ("EVENT|name" lines, name relative to $GAMEDIR) once, then exits
case " $* " in *" open --format "*) exit 0 ;; esac    # the folder watch: no events
while IFS='|' read -r e f; do printf '%s|%s/%s\n' "$e" "$GAMEDIR" "$f"; done < "$FAKE_EVENTS"
SH
chmod +x "$T/bin/inotifywait"
live() {   # live <events file> [BAIT_KILL] -> fills $LOG
  : > "$LOG"; export FAKE_EVENTS="$1" GAMEDIR="$N"; KILLV="${2:-1}"
  _bait_get() { case "$2" in BAIT_KILL) echo "$KILLV" ;; *) echo "$3" ;; esac; }
  PATH="$T/bin:$PATH" wq_bait_start; sleep 1; wq_bait_stop
}
printf 'OPEN|home/.ssh/id_ed25519\nACCESS|home/.ssh/id_ed25519\nCLOSE_NOWRITE,CLOSE|home/.ssh/id_ed25519\nOPEN|home/.aws/credentials\n' > "$T/ev1"
live "$T/ev1"
check "live: ALERT per file, deduped"    '[ "$(grep -c "^ALERT|Bait file opened" "$LOG")" = 2 ]'
check "live: names the group"            'grep -q "SSH, cloud and developer credentials" "$LOG"'
check "live: reported file recorded"     'grep -q "id_ed25519" "$N/logs/.bait-reported"'
printf 'MODIFY|home/.npmrc\nDELETE_SELF|home/.pypirc\nATTRIB|home/.netrc\n' > "$T/ev2"
live "$T/ev2"
check "live: modify / delete classes"    'grep -q "Bait file modified: .*\.npmrc" "$LOG" && grep -q "Bait file deleted or moved: .*\.pypirc" "$LOG"'
check "live: starts with INFO line"      'grep -q "^INFO|Decoys: watching" "$LOG"'

# BAIT_KILL=0 must pass the nokill flag
log() { printf '%s|%s|%s\n' "$1" "$2" "${3:-}" >> "$LOG"; }
live "$T/ev1" 0
check "BAIT_KILL=0 does not kill"        'grep -q "^ALERT|Bait file opened.*|1$" "$LOG"'
live "$T/ev1" 1
check "BAIT_KILL=1 keeps the kill switch" 'grep "^ALERT|Bait file opened" "$LOG" | grep -vq "|1$"'

echo "bait tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]

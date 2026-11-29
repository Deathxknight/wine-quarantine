#!/usr/bin/env bash
# wq-live-probe.sh - checks the wq-audit-fixes capabilities #1-#8 against a real checkout.
#
# Run from the wine-quarantine checkout root (next to config.sh), in a normal terminal, NOT as a game:
#     cp wq-live-probe.sh /mnt/wine-quarantine/ && cd /mnt/wine-quarantine && ./wq-live-probe.sh --keep
#
#  #1  /tmp, /var/tmp watcher via /proc/<pid>/root; WARN (not silence) when the game shares the host's /tmp
#  #2  content-based file rule (#! + exec bit, ELF magic), chmod +x later (attrib), reported once per file
#  #3  shells recognised by kernel name, not argv[0]: temp-dir scripts / sh -c from a temp cwd -> WARN
#  #4  native poll: first-sight judging, 1 s default interval (no POLL_INTERVAL is set here on purpose)
#  #5  home inventory: created / modified / removed files
#  #6/7 summary: launch warnings, SANDBOX DEGRADED, no CLEAN; verifier nogroups strictness + hash
#  #8  firejail helpers (Xephyr/Xvfb/xauth) not reported as "unobserved children" (with a control)
#
# Options: --keep (keep temp dir)  --no-jail (process checks only; skips #1, #8)
# Exit: 0 all executed checks passed, 1 a check failed, 2 setup problem.

set -u
QROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEEP=0; NOJAIL=0
for a in "$@"; do
  case "$a" in
    --keep) KEEP=1 ;;
    --no-jail) NOJAIL=1 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
if [ ! -f "$QROOT/config.sh" ] || [ ! -x "$QROOT/monitor.sh" ]; then
  echo "This is not the wine-quarantine checkout root: $QROOT" >&2
  echo "Copy wq-live-probe.sh next to config.sh and monitor.sh and run it from there (not as a game)." >&2
  exit 2
fi

PASS=0; FAIL=0; SKIP=0
G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; N=$'\033[0m'; [ -t 1 ] || { G=; R=; Y=; N=; }
ok()   { PASS=$((PASS+1)); printf '  %sPASS%s %s\n' "$G" "$N" "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  %sFAIL%s %s\n' "$R" "$N" "$*"; }
skip() { SKIP=$((SKIP+1)); printf '  %sSKIP%s %s\n' "$Y" "$N" "$*"; }
hdr()  { printf '\n== %s ==\n' "$*"; }
expect()     { if grep -Eq -- "$2" "$3" 2>/dev/null; then ok "$1"; else bad "$1"; fi; }
expect_not() { if grep -Eq -- "$2" "$3" 2>/dev/null; then bad "$1: $(grep -E -- "$2" "$3" | head -1)"; else ok "$1"; fi; }
expect_once() { local n; n=$(grep -Ec -- "$2" "$3" 2>/dev/null); if [ "${n:-0}" = 1 ]; then ok "$1"; else bad "$1 (reported ${n:-0} times, wanted exactly 1)"; fi; }
have() { command -v "$1" >/dev/null 2>&1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/wq-live-probe.XXXXXX")" || { echo "mktemp failed" >&2; exit 2; }
cleanup() { pkill -P $$ 2>/dev/null || true; if [ "$KEEP" = 1 ]; then echo; echo "kept: $WORK"; else rm -rf "$WORK"; fi; }
trap cleanup EXIT

# ------------------------------------------------------------------ A. static checks + summary
hdr "A1. patch markers"
chk() { if grep -q -- "$2" "$QROOT/$3" 2>/dev/null; then ok "$1"; else bad "$1  (marker '$2' missing from $3)"; fi; }
chk "#1 /tmp watcher"                     native_try_watch_tmp   monitor.sh
chk "#2 content rule"                     native_has_shebang     lib-monitor-native.sh
chk "#3 temp-dir shell rule"              native_is_tmp          lib-monitor-native.sh
chk "#4 first-sight judging"              "FIRST time it is seen" monitor.sh
chk "#4 NATIVE_POLL_INTERVAL"             NATIVE_POLL_INTERVAL   monitor.sh
chk "#5 home inventory"                   home.files             home-diff.sh
chk "#6 summary launch warnings"          LAUNCH_WARNS           summarize-run.sh
chk "#7 verifier groups check"            "supplementary groups" verify-sandbox.sh
chk "#7 WQ_NOGROUPS_STRICT"               WQ_NOGROUPS_STRICT     verify-sandbox.sh
chk "#8 helper names (Xephyr)"            Xephyr                 monitor.sh
if [ -f "$QROOT/verify-sandbox.sha256" ]; then
  if [ "$(sha256sum "$QROOT/verify-sandbox.sh" | awk '{print $1}')" = "$(head -n1 "$QROOT/verify-sandbox.sha256" | tr -d '[:space:]')" ]; then
    ok "#7 verify-sandbox.sha256 matches the edited verifier (else every launch exits 91)"
  else bad "#7 verify-sandbox.sha256 is stale: run ./verify-sandbox.sh --update-hash"; fi
else bad "#7 verify-sandbox.sha256 missing"; fi

hdr "A2. #6/#7 summarize-run.sh"
OUT="$WORK/summary.out"
summ() { ( cd "$QROOT" && timeout 60 ./summarize-run.sh "$1" "$1/logs/alerts-probe.log" 0 ) > "$OUT" 2>&1; sed -i 's/\x1b\[[0-9;]*m//g' "$OUT"; }
mk_sg() { local d="$WORK/$1"; mkdir -p "$d/logs" "$d/game" "$d/home"; printf 'EXE=x.sh\nRUNNER=native\n' > "$d/game.conf"; : > "$d/logs/alerts-probe.log"; echo "$d"; }
SG="$(mk_sg sumwarn)"
printf '%s\n' 'wq: native launch of probe (x.sh).' 'wq: not hiding /mnt: probe lives under it' \
  'Warning: NVIDIA card detected, nogroups command ignored' > "$SG/logs/launch-20260101-000000.log"
summ "$SG"
expect     "verdict says minor notes + launch warnings" 'VERDICT: OK, minor notes.*launch warning' "$OUT"
expect_not "verdict is not CLEAN with launch warnings"  'VERDICT: CLEAN' "$OUT"
expect     "NVIDIA nogroups warning listed"             'nogroups command ignored' "$OUT"
expect     "mount warning listed"                       'not hiding /mnt' "$OUT"
expect     "SANDBOX DEGRADED banner"                    'SANDBOX DEGRADED' "$OUT"
expect_not "progress lines are not warnings"            'native launch of' "$OUT"
SG="$(mk_sg sumclean)"
printf '%s\n' 'wq: native launch of probe (x.sh).' > "$SG/logs/launch-20260101-000000.log"
summ "$SG"
expect     "control: clean launch log -> CLEAN"         'VERDICT: CLEAN' "$OUT"
expect_not "control: no DEGRADED banner when clean"     'SANDBOX DEGRADED' "$OUT"
SG="$(mk_sg sumcov)"
printf '[2026-01-01 00:00:00] [INFO] Monitor coverage: 2 time(s) a child ran and exited between two polls\n' > "$SG/logs/alerts-probe.log"
summ "$SG"
expect     "monitor coverage gaps reach the summary"    'Monitor coverage' "$OUT"

# ------------------------------------------------------------------ B. live
hdr "B. live monitor runs"
LIVE=1
if ! have inotifywait; then skip "inotifywait missing (install inotify-tools): no live checks"; LIVE=0
elif [ "$NOJAIL" = 0 ] && ! have firejail; then skip "firejail missing (use --no-jail for process checks only)"; LIVE=0; fi

# run_live <name> <private-tmp 1|0> <inner-script-file>  -> sets GD GH AL CLEAN
run_live() {
  local name="$1" ptmp="$2" inner="$3" fl JPID MPID
  GD="$WORK/$name"; GH="$GD/home"; AL="$GD/alerts-live.log"; CLEAN="$GD/alerts-clean.log"
  mkdir -p "$GD/game" "$GD/logs" "$GH"
  printf 'EXE=x.sh\nRUNNER=native\nMONITOR_KILL=0\nFJ_XEPHYR=0\nFJ_TASKS_MAX=\n' > "$GD/game.conf"
  : > "$AL"
  echo original-content > "$GH/old-mod.txt"; echo gone-soon > "$GH/old-del.txt"
  export WQ_MONITOR_HOME="$GH" WQ_MONITOR_PRIVATE=1 ALERT_TERMINAL=/bin/true LOG_FLUSH_INTERVAL=1
  unset POLL_INTERVAL NATIVE_POLL_INTERVAL          # #4: the defaults are what is under test
  ( cd "$QROOT" && ./home-diff.sh snapshot "$GD" ) >/dev/null 2>&1
  if [ "$NOJAIL" = 1 ]; then
    HOME="$GH" bash -s < "$inner" >/dev/null 2>&1 &
  else
    fl="--noprofile --quiet --net=none --private=$GH"; [ "$ptmp" = 1 ] && fl="$fl --private-tmp"
    # shellcheck disable=SC2086
    firejail $fl bash -s < "$inner" > "$GD/jail.out" 2>&1 &
  fi
  JPID=$!
  ( cd "$QROOT" && timeout 70 ./monitor.sh "$GD" "$JPID" "$AL" ) > "$GD/monitor.out" 2>&1 &
  MPID=$!
  echo "  [$name] jail pid $JPID, monitor pid $MPID ..."
  for _ in $(seq 1 60); do kill -0 "$JPID" 2>/dev/null || break; sleep 1; done
  kill "$JPID" 2>/dev/null || true
  for _ in $(seq 1 20); do kill -0 "$MPID" 2>/dev/null || break; sleep 1; done
  kill "$MPID" 2>/dev/null || true
  ( cd "$QROOT" && timeout 60 ./home-diff.sh compare "$GD" "$GD/homediff-arg.log" ) > "$GD/homediff.out" 2>&1
  sed 's/\x1b\[[0-9;]*m//g' "$AL" > "$CLEAN"
}

if [ "$LIVE" = 1 ]; then
  # what the main jail does. Fed on stdin so none of this text is in a command line.
  cat > "$WORK/main-inner.sh" <<'INNER'
m=wqprobe
sleep 3
# --- #1: scripts dropped into the private temp dirs
printf '#!/bin/sh\necho hi\n' > /tmp/.wq_probe_tmp;        chmod +x /tmp/.wq_probe_tmp
printf '#!/bin/sh\necho hi\n' > /var/tmp/.wq_probe_vartmp; chmod +x /var/tmp/.wq_probe_vartmp
# --- #2: content rule in the home
printf '#!/bin/sh\necho hi\n' > "$HOME/notes.txt"; chmod +x "$HOME/notes.txt"
echo '# more' >> "$HOME/notes.txt"; sleep 1; echo '# again' >> "$HOME/notes.txt"     # rewritten: still one report
printf '#!/bin/sh\necho hi\n' > "$HOME/later.dat"; sleep 2; chmod +x "$HOME/later.dat"  # exec bit added afterwards (attrib)
cp /bin/true "$HOME/blob.bin"                                                          # ELF magic, no #!
# --- #5: inventory (created / modified / removed)
mkdir -p "$HOME/work"; echo data > "$HOME/work/data.txt"
echo changed > "$HOME/old-mod.txt"; rm -f "$HOME/old-del.txt"
sleep 1
# --- #4: a 1.4 s child (longer than the 1 s poll, shorter than the old two-poll rule needs)
sleep 1.4
# --- #3: shells by kernel name
printf '#!/bin/sh\nsleep 2.2\ntrue\n' > /tmp/wq_probe_run.sh
sh /tmp/wq_probe_run.sh                                                                # script run from a temp dir
ln -s /bin/sh /tmp/wq-helper
( cd /tmp && exec -a notashell /tmp/wq-helper -c "sleep 2.6; true # ${m}-argv0" )      # argv[0] lies, kernel name is sh
sh -c "sleep 1.8; true # ${m}-benign"                                                  # control: sh -c from the home, not a temp dir
# --- #8: a helper-named parent reaping short children, and a control with an ordinary name
cp "$(command -v bash)" "$HOME/Xephyr"; cp "$(command -v bash)" "$HOME/wqctl"
"$HOME/Xephyr" -c 'for i in 1 2 3 4 5 6; do /bin/true; sleep 0.4; done'
"$HOME/wqctl"  -c 'for i in 1 2 3 4 5 6; do /bin/true; sleep 0.4; done'
sleep 1
INNER
  printf 'sleep 6\n' > "$WORK/shared-inner.sh"

  run_live main 1 "$WORK/main-inner.sh"
  if [ ! -s "$CLEAN" ]; then bad "the monitor wrote no alert log (see $GD/monitor.out)"; else ok "monitor ran and wrote an alert log"; fi

  hdr "#1 temp dirs watched, or a WARN"
  if [ "$NOJAIL" = 1 ]; then skip "needs the jail's private /tmp"
  else
    if grep -Eq "also watching the game's private" "$CLEAN"; then
      ok "watcher started on the game's private temp dirs"
      expect "script in the game's /tmp is flagged"      'WARN.*temp dir: /tmp/\.wq_probe_tmp' "$CLEAN"
      expect "script in the game's /var/tmp is flagged"  'WARN.*temp dir: /var/tmp/\.wq_probe_vartmp' "$CLEAN"
    else
      bad "no sign of a /tmp watcher: $(grep -E 'could not be reached|shares the host' "$CLEAN" | head -1)"
    fi
    MAIN_CLEAN="$CLEAN"
    run_live shared 0 "$WORK/shared-inner.sh"
    expect "jail without --private-tmp: WARN instead of silence" 'WARN.*(shares the host|could not be reached).*(/tmp|/var/tmp)' "$CLEAN"
    CLEAN="$MAIN_CLEAN"; GD="$WORK/main"
  fi

  hdr "#2 content-based file rule"
  expect      "#! script + exec bit renamed notes.txt flagged"   'WARN.*written in home: notes\.txt' "$CLEAN"
  expect_once "notes.txt (written 3 times) reported once"        'written in home: notes\.txt' "$CLEAN"
  expect      "later chmod +x on later.dat flagged (attrib)"     'WARN.*written in home: later\.dat' "$CLEAN"
  expect_once "later.dat reported once"                          'written in home: later\.dat' "$CLEAN"
  expect      "ELF binary named blob.bin flagged"                'WARN.*written in home: blob\.bin' "$CLEAN"
  expect_not  "plain data file work/data.txt not flagged"        '(WARN|ALERT).*data\.txt' "$CLEAN"

  hdr "#3 shells by kernel name"
  expect     "script run from /tmp flagged"                      'WARN.*temp.*wq_probe_run\.sh' "$CLEAN"
  expect     "sh -c from /tmp cwd with argv[0]=notashell flagged" 'WARN.*temp.*wqprobe-argv0' "$CLEAN"
  expect_not "control: sh -c from the home is not flagged"       '(WARN|ALERT).*wqprobe-benign' "$CLEAN"

  hdr "#4 poll gap"
  expect "1.4 s child seen with default settings"                'New process.*sleep 1\.4' "$CLEAN"
  expect "1.8 s control child seen"                              'New process.*wqprobe-benign' "$CLEAN"

  hdr "#5 home inventory"
  expect "home-diff summary line"                                'Home diff: [0-9]+ other file' "$GD/homediff.out"
  cat "$GD"/logs/homediff-*.log > "$GD/homediff-all.log" 2>/dev/null || cat "$GD/homediff-arg.log" > "$GD/homediff-all.log" 2>/dev/null
  expect "created ~/work/data.txt listed"                        'created +~/work/data\.txt' "$GD/homediff-all.log"
  expect "modified ~/old-mod.txt listed"                         'modified +~/old-mod\.txt' "$GD/homediff-all.log"
  expect "removed ~/old-del.txt listed"                          'removed +~/old-del\.txt' "$GD/homediff-all.log"

  hdr "#8 firejail helpers are not 'unobserved children'"
  if [ "$NOJAIL" = 1 ]; then skip "needs the same jail run (parent comm test still applies, but run without --no-jail for the full picture)"; fi
  expect     "control: ordinary-named parent IS reported (detection works)" 'finished before it could be inspected.*wqctl' "$CLEAN"
  expect_not "Xephyr-named parent is NOT reported"                          'finished before it could be inspected.*Xephyr' "$CLEAN"

  echo; echo "  alert log of the main run (INFO lines trimmed):"
  grep -v '\[INFO\]' "$CLEAN" | sed 's/^/    /' | head -50
fi

hdr "result"
printf 'PASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" -gt 0 ]; then
  echo "Run with --keep and send <kept dir>/main/alerts-live.log (full, with INFO), monitor.out, jail.out and homediff.out."
  exit 1
fi
exit 0

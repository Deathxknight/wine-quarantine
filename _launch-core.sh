#!/bin/bash
# _launch-core.sh <GameName>  (internal, called by each game's launch-quarantine.sh)
# Runs a quarantined game in the sandbox with the monitor attached.

set -euo pipefail

QROOT="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
# shellcheck source=config.sh
source "$QROOT/config.sh" || { echo "FATAL: cannot load $QROOT/config.sh" >&2; exit 1; }
# shellcheck source=lib-firejail.sh
source "$QROOT/lib-firejail.sh" || { echo "FATAL: cannot load $QROOT/lib-firejail.sh" >&2; exit 1; }
source "$QROOT/lib-runtime.sh" || { echo "FATAL: cannot load $QROOT/lib-runtime.sh" >&2; exit 1; }
# shellcheck source=lib-bait.sh
source "$QROOT/lib-bait.sh" 2>/dev/null || true   # decoy credential files for stealers; optional, nothing else depends on it
check_deps || exit 1

# per-phase timing, so a slow launch can be traced to the step that was slow (WQ_TIMING=0 silences it)
WQ_T0=$SECONDS; WQ_TL=$SECONDS
wq_phase() { [ "${WQ_TIMING:-1}" = 0 ] || echo "[timing] $1: $((SECONDS - WQ_TL)) s (total $((SECONDS - WQ_T0)) s)"; WQ_TL=$SECONDS; }

# wq_prefix_sig <prefix>: prints a signature of the prefix's core state, fails while the core files are missing.
# $2 = strict: also needs .update-timestamp, which wineboot writes last, once the prefix is fully set up.
wq_prefix_sig() {
  local p="$1"
  [ -f "$p/system.reg" ] && [ -f "$p/user.reg" ] && [ -f "$p/userdef.reg" ] \
    && [ -f "$p/drive_c/windows/system32/explorer.exe" ] || return 1
  [ "${2:-}" != strict ] || [ -f "$p/.update-timestamp" ] || return 1
  printf '%s|%s' "$(stat -c '%Y.%s' "$p/system.reg" "$p/user.reg" "$p/userdef.reg" 2>/dev/null | tr '\n' ' ')" \
    "$(ls -f "$p/drive_c/windows/system32" 2>/dev/null | wc -l)"
}
# SIGINT is what "wineserver -k" sends: the server saves the registry and exits. The sandbox shares the host PID
# namespace, so the bootstrap's own wineserver (matched by its WINEPREFIX) can be reached from here.
wq_boot_wineserver_stop() {
  local pid
  for pid in $(pgrep -u "$(id -u)" -x wineserver 2>/dev/null); do
    tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -qxF "WINEPREFIX=$1" && kill -INT "$pid" 2>/dev/null || true
  done
}

[ $# -eq 1 ] || { echo "Usage: _launch-core.sh <GameName>" >&2; exit 1; }
GAMENAME="${1%/}"
case "$GAMENAME" in
  ""|*/*|.|..) echo "Error: invalid game name '$1'" >&2; exit 1 ;;
esac

GAMEDIR="$QROOT/$GAMENAME"
[ -d "$GAMEDIR/game" ] || { echo "Error: no such game: $GAMENAME" >&2; exit 1; }
GAMEDIR="$(readlink -f "$GAMEDIR")"
mkdir -p "$UMU_DATA"
UMU_DATA="$(readlink -f "$UMU_DATA")"

# exe comes from game.conf, which is only ever read as data.
# WQ_RUN_EXE (set by wq-ui's "Run setup file") runs one other file from game/ for this launch only, e.g. an
# installer, and leaves game.conf alone. The prefix it installs into is the game's own, so afterwards the
# installed program can be chosen with Set executable (it is listed as @prefix/drive_c/...).
if [ -n "${WQ_RUN_EXE:-}" ]; then
  EXE="$WQ_RUN_EXE"
  echo "wq: one-time run of $EXE (EXE= in game.conf is not changed)"
else
  EXE="$(read_game_conf "$GAMEDIR" EXE)" || { echo "Error: no EXE= line in $GAMEDIR/game.conf" >&2; exit 1; }
  [ "$EXE" != "CHANGE_ME.exe" ] || { echo "Error: set EXE= in $GAMEDIR/game.conf first" >&2; exit 1; }
fi
valid_exe_rel "$EXE" || { echo "Error: bad EXE path in game.conf" >&2; exit 1; }

EXE_ROOT="$(wq_exe_root "$GAMEDIR" "$EXE")"      # game/, or prefix/ for an @prefix/ program
EXE_SUB="$(wq_exe_rel "$EXE")"
[ -n "$EXE_SUB" ] || { echo "Error: bad EXE path in game.conf" >&2; exit 1; }
EXEDIR="$(readlink -f "$EXE_ROOT/$(dirname "$EXE_SUB")")"
case "$EXEDIR/" in
  "$EXE_ROOT/"*) ;;
  *) echo "Error: exe directory resolves outside ${EXE_ROOT#"$GAMEDIR"/}/" >&2; exit 1 ;;
esac
EXE_REL_PATH="./$(basename "$EXE_SUB")"
[ -f "$EXEDIR/${EXE_REL_PATH#./}" ] || { echo "Error: exe not found: $EXEDIR/${EXE_REL_PATH#./}" >&2; exit 1; }
# the file itself may be a symlink the game planted on an earlier run: it has to stay inside that folder too
_exe_real="$(readlink -f "$EXEDIR/${EXE_REL_PATH#./}")"
_exe_ok=0
case "$_exe_real" in "$EXE_ROOT/"*) _exe_ok=1 ;; esac
# wq-ui's CMD button: Proton's prefix has cmd.exe as a symlink into the Proton build. That one file, and only
# when the link ends at a cmd.exe inside a Proton folder (PROTON_SEARCH_DIRS), is allowed. Nothing else is.
if [ "$_exe_ok" -eq 0 ] && [ "${WQ_WINE_CMD:-0}" = 1 ] && [ "$EXE" = "@prefix/drive_c/windows/system32/cmd.exe" ] \
   && [ "$(basename "$_exe_real")" = cmd.exe ]; then
  for _pd in "${PROTON_SEARCH_DIRS[@]}"; do
    _pd="$(readlink -f "$_pd" 2>/dev/null)" || continue
    case "$_exe_real" in "$_pd/"*) _exe_ok=1 ;; esac
  done
fi
[ "$_exe_ok" -eq 1 ] || { echo "Error: the exe is a symlink that points outside ${EXE_ROOT#"$GAMEDIR"/}/" >&2; exit 1; }

LOGDIR="$GAMEDIR/logs"
mkdir -p "$LOGDIR"
ALERTLOG="$LOGDIR/alerts-$(date +%Y%m%d-%H%M%S).log"
: > "$ALERTLOG"   # a new run starts with an empty log: wq-ui switches to it at once instead of showing the last run until the first line is written

# everything printed from here on (sandbox verify failures, umu tracebacks...)
# is also saved, so the wq-ui Debug report can include it
LAUNCHLOG="$LOGDIR/launch-$(date +%Y%m%d-%H%M%S).log"
# log stays plain text, wq-colorize only colours what goes to a terminal.
# The logger ignores TERM/INT/HUP: on Stop the whole group gets the signal, and it has to
# outlive the game or the summary below would write into a dead pipe.
if [ -x "$QROOT/wq-colorize" ]; then
  exec > >(trap '' TERM INT HUP; tee -a "$LAUNCHLOG" | "$QROOT/wq-colorize") 2>&1
else
  exec > >(trap '' TERM INT HUP; tee -a "$LAUNCHLOG") 2>&1
fi

# Stop in the app signals this whole process group. The sandbox and the monitor die, but this
# script carries on to the registry diff, the ClamAV scan and the verdict, which is what you
# want after stopping a game you don't trust. (A handler rather than ignore, since children reset handlers.)
STOP_REQUESTED=0
trap 'STOP_REQUESTED=1' TERM INT HUP

# pre-launch scan: refuses the launch on a ClamAV detection, out-of-date signatures or a high static
# risk score (wq-prescan.sh; PRESCAN=0 in game.conf turns it off for this game)
if ! "$QROOT/wq-prescan.sh" "$GAMENAME" --alertlog "$ALERTLOG"; then
  echo "wq: aborting launch"
  sleep 1   # the tee'd launch log has to flush: summarize-run.sh reads the line above from it
  "$QROOT/summarize-run.sh" "$GAMEDIR" "$ALERTLOG" 97 || true
  exit 97
fi

wq_phase "pre-launch scan"
PROTONPATH="$(find_proton "$GAMEDIR" || true)"
[ -n "$PROTONPATH" ] || { echo "FATAL: no Proton build found. See config.sh." >&2; exit 1; }
WINESERVER="$(find_wineserver "$PROTONPATH" || true)"

# prune old logs
find "$LOGDIR" -maxdepth 1 -type f \
  \( -name 'alerts-*.log' -o -name 'regdiff-*.log' -o -name 'launch-*.log' -o -name 'graph-*.html' \) \
  -mtime +"$LOG_RETENTION_DAYS" -delete 2>/dev/null || true

export EXE_REL_PATH
export WINEPREFIX="$GAMEDIR/prefix"
export PROTONPATH
export XDG_DATA_HOME="$UMU_DATA"
export GAMEDIR
export LUTRIS_UMU

# the runtime can't be downloaded from inside the sandbox (no network)
if [ -n "$LUTRIS_UMU" ] && ! ls "$UMU_DATA/umu"/steamrt* >/dev/null 2>&1; then
  echo "[launcher] umu runtime is not downloaded yet. Run ./install.sh once (needs internet), then launch again." >&2
  exit 1
fi

mkdir -p "$GAMEDIR/prefix"
PREFIX_FRESH=0
[ ! -f "$GAMEDIR/prefix/system.reg" ] && PREFIX_FRESH=1

# A different Proton than the one that made the prefix makes Proton rewrite the prefix's builtin
# DLLs on the next start. Do that in the unmonitored bootstrap step below, otherwise the monitor
# sees hundreds of system32 writes and the kill switch fires on Proton itself.
PREFIX_UPGRADE=0
_new_ver="$(proton_build_version "$PROTONPATH")"
# The prefix's own `version` file holds Proton's internal prefix version ("11.0-100"), not the build name
# ("GE-Proton11-14"), so comparing the two said "changed" on every launch and re-ran the bootstrap each time.
# The launcher therefore records the build that last bootstrapped the prefix here (outside prefix/ and
# game/, so the game can't touch it). Without the stamp (first run after this change) it falls back to the
# prefix's version file and writes the stamp once the bootstrap has finished.
WQ_BUILD_STAMP="$GAMEDIR/.wq-proton-build"
if [ "$PREFIX_FRESH" -eq 0 ]; then
  _pfx_ver=""
  [ -f "$WQ_BUILD_STAMP" ] && _pfx_ver="$(head -n1 "$WQ_BUILD_STAMP" 2>/dev/null | tr -d '\r\n')"
  [ -n "$_pfx_ver" ] || _pfx_ver="$(prefix_proton_version "$GAMEDIR/prefix" 2>/dev/null || true)"
  if [ "$_pfx_ver" != "$_new_ver" ]; then
    PREFIX_UPGRADE=1
    echo "[launcher] Prefix was made with '${_pfx_ver:-unknown}', running '$_new_ver': upgrading it before monitoring starts."
    echo "[launcher] (Going back to an older Proton than the prefix's is not supported by Proton: pin the right one in proton.path.)"
  fi
fi

wq_scrub_env_args   # sets WQ_ENV_SCRUB: "-u NAME" for every secret-looking variable of this shell
WQ_LIMITS_SUPPORTED=1  # wq-ui integration: both firejail calls below use WQ_LIMIT_PREFIX
apply_game_profile "$GAMEDIR"  # wq-ui integration
# Shell / CMD sessions (wq-ui sets WQ_NO_XEPHYR=1) show no game window, so they get no private X server
# (its empty black window used to pop up) and no display at all.
WQ_MAIN_NODISPLAY=()
if [ "${WQ_NO_XEPHYR:-0}" = 1 ]; then
  wq_drop_x11 "${QUARANTINE_FIREJAIL_ARGS[@]}"
  QUARANTINE_FIREJAIL_ARGS=("${WQ_NOX11[@]}")
  WQ_MAIN_NODISPLAY=(-u DISPLAY -u WAYLAND_DISPLAY -u XAUTHORITY)
fi
mapfile -t WL_ARGS < <(build_whitelist_args "$GAMEDIR" "$UMU_DATA")
mapfile -t BL_ARGS < <(build_blacklist_args)
mapfile -t -O "${#WL_ARGS[@]}" WL_ARGS < <(profile_extra_whitelist_args)  # wq-ui integration

# dry-run the exact firejail arguments: if firejail refuses them the game must not be reported as run
if ! wq_firejail_check "${QUARANTINE_FIREJAIL_ARGS[@]}" "${WL_ARGS[@]}" "${BL_ARGS[@]}"; then
  sleep 1   # the tee'd launch log has to flush: summarize-run.sh reads the line above from it
  "$QROOT/summarize-run.sh" "$GAMEDIR" "$ALERTLOG" 97 || true
  exit 97
fi

# firejail cannot drop supplementary groups on NVIDIA systems ("nogroups command ignored"). Refusing every
# launch for that would just push people to switch the whole check off, so there the verifier reports it as
# DEGRADED (visible in the run summary) and still refuses for root-equivalent groups (docker, disk, sudo...).
# WQ_NOGROUPS_STRICT=1 forces the old behaviour (refuse on any leftover group).
wq_nogroups_policy   # lib-firejail.sh: NVIDIA / FJ_NO_GPU handling of --nogroups, shared with the native launcher

# verify-sandbox.sh reads these from inside the sandbox
export QVERIFY_GAMEDIR="$GAMEDIR"
export QVERIFY_UMU_DATA="$UMU_DATA"
export QVERIFY_HOST_USER="${USER:-$(id -un)}"
QVERIFY_WL_PATHS="$(printf '%s\n' "${WL_ARGS[@]}" | sed -n 's/^--whitelist=//p')"
export QVERIFY_WL_PATHS

# first run: let wine populate the prefix before monitoring starts
if [ "$PREFIX_FRESH" -eq 1 ] || [ "$PREFIX_UPGRADE" -eq 1 ]; then
  if [ "$PREFIX_FRESH" -eq 1 ]; then
    echo "Fresh prefix detected - bootstrapping before monitored run..."
  else
    echo "Proton version changed - upgrading the prefix before monitored run..."
  fi
  echo "(Wine will populate system32. This phase is not monitored.)"

  cd "$GAMEDIR/game"
  BOOTSTRAP_BAT="$GAMEDIR/game/_bootstrap.bat"
  # game/ is writable by the game: a symlink left here would make the write below land on a host file
  rm -f -- "$BOOTSTRAP_BAT"
  printf '@echo off\r\nexit /b 0\r\n' > "$BOOTSTRAP_BAT"

  echo "[launcher] bootstrap: running through _umu-run-wrapper, 120 s limit. Live output below (also in $LOGDIR/bootstrap.log)"
  : >"$LOGDIR/bootstrap.log"
  # show the bootstrap log live: it used to be silent, so a stall looked like a frozen launcher
  tail -n +1 -F "$LOGDIR/bootstrap.log" 2>/dev/null &
  BOOT_TAIL_PID=$!

  # No display for the bootstrap: it only creates the prefix. With DISPLAY set, wine tries the real X server,
  # the sandbox refuses ("Authorization required...") and wineboot then waits forever. Without one, wine runs headless.
  # WQ_BOOTSTRAP_DISPLAY=1 keeps the display (old behaviour).
  BOOT_NODISPLAY=(-u DISPLAY -u WAYLAND_DISPLAY -u XAUTHORITY)
  # The bootstrap shows nothing, so it runs without the private X server too (no Xephyr window while the
  # prefix is made). WQ_BOOTSTRAP_DISPLAY=1 keeps the old behaviour: Xephyr and the host DISPLAY.
  wq_drop_x11 "${QUARANTINE_FIREJAIL_ARGS[@]}"
  BOOT_FJ_ARGS=("${WQ_NOX11[@]}")
  if [ "${WQ_BOOTSTRAP_DISPLAY:-0}" = 1 ]; then BOOT_NODISPLAY=(); BOOT_FJ_ARGS=("${QUARANTINE_FIREJAIL_ARGS[@]}"); fi
  # The 120 s limit below only stops the program inside the sandbox. If firejail itself keeps running (a Wine process
  # that outlived the timeout, a sandbox that does not close), the launcher used to wait on it forever. So firejail runs
  # in the background under a watchdog: shortly before the limit it writes what is running in the sandbox into
  # bootstrap.log (a stall can then be diagnosed), and 20 s after the limit the bootstrap sandbox is shut down.
  # WQ_BOOTSTRAP_TIMEOUT=<seconds> changes the 120.
  BOOT_LIMIT="${WQ_BOOTSTRAP_TIMEOUT:-120}"
  [[ "$BOOT_LIMIT" =~ ^[0-9]+$ ]] && [ "$BOOT_LIMIT" -ge 30 ] || BOOT_LIMIT=120
  BOOT_NAME="$(wq_sandbox_name "$GAMENAME")-boot"
  ${WQ_LIMIT_PREFIX[@]+"${WQ_LIMIT_PREFIX[@]}"} env -u DBUS_SESSION_BUS_ADDRESS -u SSH_AUTH_SOCK ${BOOT_NODISPLAY[@]+"${BOOT_NODISPLAY[@]}"} ${WQ_ENV_SCRUB[@]+"${WQ_ENV_SCRUB[@]}"} \
    firejail --name="$BOOT_NAME" "${BOOT_FJ_ARGS[@]}" "${WL_ARGS[@]}" "${BL_ARGS[@]}" -- \
      timeout -k 5 "$BOOT_LIMIT" "$QROOT/_umu-run-wrapper" "./_bootstrap.bat" \
      >>"$LOGDIR/bootstrap.log" 2>&1 </dev/null &
  BOOT_PID=$!
  BOOT_T=0; BOOT_DUMPED=0; BOOT_FORCED=0
  # The batch file is just "exit /b 0", but cmd.exe/conhost can sit forever in a headless sandbox (the whole 120 s +
  # 20 s was spent waiting for nothing). The bootstrap exists to make the prefix, so as soon as the prefix is complete
  # and has stopped changing the bootstrap sandbox is closed, whatever the batch file is doing.
  # WQ_BOOTSTRAP_EARLY=0 goes back to waiting for the batch file.
  BOOT_EARLY="${WQ_BOOTSTRAP_EARLY:-1}"; BOOT_EARLY_DONE=0; BOOT_DEADLINE=$((BOOT_LIMIT + 20))
  BOOT_KILL_AT=0
  BOOT_SIG_S=""; BOOT_SIG_L=""; BOOT_N_S=0; BOOT_N_L=0
  while kill -0 "$BOOT_PID" 2>/dev/null; do
    sleep 1; BOOT_T=$((BOOT_T + 1))
    if [ "$BOOT_EARLY" = 1 ] && [ "$BOOT_EARLY_DONE" = 0 ] && [ "$BOOT_T" -ge 3 ]; then
      # strict: wineboot finished (.update-timestamp) and nothing changed for 3 s
      _s="$(wq_prefix_sig "$GAMEDIR/prefix" strict || true)"
      if [ -n "$_s" ] && [ "$_s" = "$BOOT_SIG_S" ]; then BOOT_N_S=$((BOOT_N_S + 1)); else BOOT_N_S=0; fi
      BOOT_SIG_S="$_s"
      # loose: no .update-timestamp, but the core files exist and nothing changed for 15 s
      _l="$(wq_prefix_sig "$GAMEDIR/prefix" || true)"
      if [ -n "$_l" ] && [ "$_l" = "$BOOT_SIG_L" ]; then BOOT_N_L=$((BOOT_N_L + 1)); else BOOT_N_L=0; fi
      BOOT_SIG_L="$_l"
      if [ "$BOOT_N_S" -ge 3 ] || [ "$BOOT_N_L" -ge 15 ]; then
        BOOT_EARLY_DONE=1
        echo "[launcher] bootstrap: the prefix is complete after ${BOOT_T} s, closing the bootstrap sandbox (not waiting for the batch file)" >>"$LOGDIR/bootstrap.log"
        wq_boot_wineserver_stop "$GAMEDIR/prefix"
        BOOT_KILL_AT=$((BOOT_T + 2))   # the server stopping normally ends the sandbox in a second or two
        BOOT_DEADLINE=$((BOOT_T + 8))
      fi
    fi
    if [ "$BOOT_KILL_AT" -gt 0 ] && [ "$BOOT_T" -ge "$BOOT_KILL_AT" ]; then
      # Still up: end umu-run itself. A SIGTERM (what the sandbox shutdown sends) runs umu's signal handler, which walks
      # /proc and dies with "PermissionError: /proc/1/status" in the sandbox; SIGKILL has no handler, so no traceback.
      BOOT_KILL_AT=0
      pkill -KILL -u "$(id -u)" -f 'umu-run \./_bootstrap\.bat' 2>/dev/null || true
    fi
    if [ "$BOOT_DUMPED" = 0 ] && [ "$BOOT_T" -ge $((BOOT_LIMIT - 10)) ]; then
      BOOT_DUMPED=1
      {
        echo "[launcher] bootstrap: still running after ${BOOT_T} s. What is running in the sandbox (pid, parent, age, state, kernel wait):"
        ps -eo pid,ppid,etime,stat,wchan:24,args --forest 2>/dev/null | grep -E 'umu|wine|proton|pv-|steam|firejail|_bootstrap|conhost|services' \
          | grep -v grep | cut -c1-200 | head -40 || true
      } >>"$LOGDIR/bootstrap.log" 2>&1
    fi
    if [ "$BOOT_T" -ge "$BOOT_DEADLINE" ]; then
      BOOT_FORCED=1
      echo "[launcher] bootstrap: the sandbox is still up ${BOOT_T} s in, shutting it down" >>"$LOGDIR/bootstrap.log"
      firejail --shutdown="$BOOT_NAME" >>"$LOGDIR/bootstrap.log" 2>&1 || true
      sleep 3
      kill -TERM "$BOOT_PID" 2>/dev/null || true
      sleep 3
      kill -KILL "$BOOT_PID" 2>/dev/null || true
      break
    fi
  done
  BOOT_RC=0; wait "$BOOT_PID" 2>/dev/null || BOOT_RC=$?      # (|| keeps set -e from ending the launcher on a timeout)
  if [ "$BOOT_EARLY_DONE" = 1 ]; then BOOT_RC=0; elif [ "$BOOT_FORCED" = 1 ]; then BOOT_RC=124; fi
  [ "$BOOT_RC" -eq 0 ] || echo "[launcher] bootstrap exited with code $BOOT_RC (124 = hit the ${BOOT_LIMIT} s limit). The process list at that moment is in $LOGDIR/bootstrap.log"

  sleep 0.3
  kill "$BOOT_TAIL_PID" 2>/dev/null || true
  wait "$BOOT_TAIL_PID" 2>/dev/null || true
  echo "[launcher] bootstrap step finished, cleaning up wine processes..."

  rm -f "$BOOTSTRAP_BAT"
  if [ -n "$WINESERVER" ]; then
    # bounded: a leftover wine process must not hang the launcher here forever
    WINEPREFIX="$GAMEDIR/prefix" timeout 15 "$WINESERVER" -k 2>/dev/null || true
    WINEPREFIX="$GAMEDIR/prefix" timeout 30 "$WINESERVER" -w 2>/dev/null || true
  fi
  sleep 0.5
  if [ "$BOOT_RC" -ne 0 ] && [ "$BOOT_RC" -ne 124 ] && [ ! -d "$GAMEDIR/prefix/drive_c/windows/system32" ]; then
    # the bootstrap died before wine ran (firejail/Xephyr refused, bad argument...): say so instead of
    # carrying on with "Bootstrap complete" and an X-Ray baseline of an empty prefix
    echo "FATAL: bootstrap failed (exit $BOOT_RC) before wine created the prefix. Last lines of $LOGDIR/bootstrap.log:" >&2
    tail -n 20 "$LOGDIR/bootstrap.log" >&2 || true
    exit 1
  fi
  if [ ! -f "$GAMEDIR/prefix/system.reg" ]; then
    echo "FATAL: bootstrap did not create the prefix. Last lines of $LOGDIR/bootstrap.log:" >&2
    tail -n 20 "$LOGDIR/bootstrap.log" >&2 || true
    exit 1
  fi
  # decoy credential files go in now, so the baselines below (ClamAV, X-Ray) count them as part of the prefix
  ! declare -F wq_bait_plant >/dev/null 2>&1 || wq_bait_plant "$GAMEDIR" wine || true
  # everything in the prefix right now is Wine's own runtime: wq-scan.sh skips it unless the game touches it later
  # only a fresh prefix is all Wine's own; after an upgrade, anything the game left there earlier
  # must still be scanned
  [ "$PREFIX_FRESH" -eq 1 ] && touch "$GAMEDIR/.clam-baseline"
  # X-Ray baseline, now that Wine has populated the prefix. Taking it any earlier (when the game was added, or
  # just before this launch) records an empty prefix/, so Wine's own files would all show up as new.
  # Overwrites the pre-launch snapshot the UI took. Best effort; WQ_XRAY_BASELINE=0 turns it off.
  if [ "${WQ_XRAY_BASELINE:-1}" != 0 ] && command -v python3 >/dev/null 2>&1; then
    python3 "$QROOT/wq-ui/wq_xray_core.py" --baseline "$QROOT/$GAMENAME" \
      || echo "(X-Ray baseline not saved; use 'Set baseline now' on the X-Ray tab)"
  fi
  printf '%s\n' "$_new_ver" > "$WQ_BUILD_STAMP" 2>/dev/null || true
  echo "Bootstrap complete. Starting monitored run."
  wq_phase "bootstrap + baselines"
fi

# decoys for a prefix that already existed; a no-op when every one is still in place
! declare -F wq_bait_plant >/dev/null 2>&1 || wq_bait_plant "$GAMEDIR" wine || true
# decoys planted just now are not in the X-Ray baseline the UI took before this launch: count them as existing files
[ -f "$QROOT/wq-ui/wq_xray_core.py" ] && command -v python3 >/dev/null 2>&1 && python3 "$QROOT/wq-ui/wq_xray_core.py" --merge-bait "$GAMEDIR" || true

[ "$STOP_REQUESTED" -eq 0 ] || { echo "Stopped before the game started."; exit 130; }
wq_phase "decoys + X-Ray merge"

cd "$EXEDIR"

"$QROOT/reg-diff.sh" snapshot "$GAMEDIR"

# the Proton build's own DLL/EXE list (lib-runtime.sh): the monitor uses it to recognise Proton's
# system32 writes. Built here, before the game starts, so the monitor never waits on hashing.
mkdir -p "$GAMEDIR/logs"
if ! runtime_build_allowlist "$PROTONPATH" "$GAMEDIR/logs/.runtime-allowlist" 2>/dev/null; then
  rm -f "$GAMEDIR/logs/.runtime-allowlist"
  echo "[launcher] no Proton file list ($PROTONPATH): system32 writes are judged by name only" >&2
fi

# FJ_UMU_RO: from here on (the bootstrap above is done) the shared umu data folder is read-only. Last on the line, so it wins
# over the read-write the whitelist gave it. The verifier checks from inside that it really is read-only.
mapfile -t UMU_RO_ARGS < <(profile_umu_ro_args "$UMU_DATA")
# umu (offline) writes a "<runtime>/.installed.ok" marker on first start when it is missing. A prefix that was
# bootstrapped before the marker existed never gets it, and under a read-only umu folder that write fails
# ("Read-only file system" in _check_offline_runtime). So write it here, on the host, before the jail starts.
# Only into a runtime folder that has content, so an empty or half-downloaded one is not marked as installed.
if [ "${#UMU_RO_ARGS[@]}" -gt 0 ]; then
  for _rt in "$UMU_DATA/umu"/steamrt*; do
    [ -d "$_rt" ] && [ ! -e "$_rt/.installed.ok" ] || continue
    [ -n "$(ls -A "$_rt" 2>/dev/null)" ] || continue
    printf 'ok\n' > "$_rt/.installed.ok" 2>/dev/null \
      && echo "wq: wrote $_rt/.installed.ok (umu marker, so the read-only umu data does not break the launch)" >&2
  done
fi
if [ "${#UMU_RO_ARGS[@]}" -gt 0 ]; then
  export QVERIFY_UMU_RO=1
  echo "wq: umu data is read-only for this run (FJ_UMU_RO). If the game fails with 'Read-only file system', turn that option off." >&2
fi

# decoys: reset their access time now, so a read from here on is the first one (the sweep after the run relies on it)
! declare -F wq_bait_arm >/dev/null 2>&1 || wq_bait_arm "$GAMEDIR" || true
wq_phase "snapshots + allowlist + umu marker"

${WQ_LIMIT_PREFIX[@]+"${WQ_LIMIT_PREFIX[@]}"} env -u DBUS_SESSION_BUS_ADDRESS -u SSH_AUTH_SOCK ${WQ_MAIN_NODISPLAY[@]+"${WQ_MAIN_NODISPLAY[@]}"} ${WQ_ENV_SCRUB[@]+"${WQ_ENV_SCRUB[@]}"} \
  firejail --name="$(wq_sandbox_name "$GAMENAME")" "${QUARANTINE_FIREJAIL_ARGS[@]}" "${WL_ARGS[@]}" ${UMU_RO_ARGS[@]+"${UMU_RO_ARGS[@]}"} "${BL_ARGS[@]}" -- \
    bash -c '
      "$0/verify-sandbox.sh" || exit $?
      exec "$0/_umu-run-wrapper" "$EXE_REL_PATH"
    ' "$QROOT" &

GAME_PID=$!
sleep 1

GAME_REAPED=0
if ! kill -0 "$GAME_PID" 2>/dev/null; then
  EARLY_RC=0; wait "$GAME_PID" 2>/dev/null || EARLY_RC=$?
  if [ "$EARLY_RC" -ne 0 ]; then
    echo "FATAL: firejail failed to start (or sandbox verification aborted), exit code $EARLY_RC" >&2
    # a failed preflight gets the proper verdict instead of just an error line
    case "$EARLY_RC" in 90|91|97) "$QROOT/summarize-run.sh" "$GAMEDIR" "$ALERTLOG" "$EARLY_RC" || true ;; esac
    exit 1
  fi
  # exit code 0 within a second: the program simply finished quickly. Carry on to the post-run
  # checks (registry diff, scans, verdict) instead of reporting a launch failure and skipping them.
  GAME_REAPED=1
fi

# wq-ui: run the monitor in the background; the Qt UI tails logs/alerts-*.log,
# so no visible terminal is needed. Set WQ_MONITOR_TERMINAL=1 to restore the old behaviour.
if [ "${WQ_MONITOR_TERMINAL:-0}" = "1" ]; then
  TERM_BIN="$(detect_terminal 2>/dev/null || true)"
  if [ -n "$TERM_BIN" ]; then
    term_run "$TERM_BIN" "Malware Monitor: $GAMENAME" "" \
      bash -c '"$@"; if [ "${WQ_MONITOR_HOLD:-0}" = 1 ]; then exec bash; fi' _ "$QROOT/monitor.sh" "$GAMEDIR" "$GAME_PID" "$ALERTLOG" &
    MONITOR_PID=$!
  fi
else
  "$QROOT/monitor.sh" "$GAMEDIR" "$GAME_PID" "$ALERTLOG" \
    >>"$GAMEDIR/logs/monitor.out" 2>&1 &
  MONITOR_PID=$!
fi

# web of the run: logs/graph-latest.html follows the newest run, so a browser window left open on it keeps updating
[ -f "$QROOT/wq-graph.py" ] && { python3 -I "$QROOT/wq-graph.py" "$GAMEDIR" --watch >/dev/null 2>&1 </dev/null & } || true

# wait returns early when Stop's signal is trapped, so keep waiting until the sandbox is really gone.
# GAME_RC is firejail's exit code: 90/91 = sandbox verification failed, 97 = native preflight failed.
GAME_RC=0
while [ "$GAME_REAPED" -eq 0 ]; do
  GAME_RC=0; wait "$GAME_PID" || GAME_RC=$?      # (|| keeps set -e from ending the script)
  kill -0 "$GAME_PID" 2>/dev/null || break
done

if [ -n "${MONITOR_PID:-}" ]; then
  for _ in 1 2 3 4 5; do
    kill -0 "$MONITOR_PID" 2>/dev/null || break
    sleep 1
  done
  wait "$MONITOR_PID" 2>/dev/null || true
fi

wq_phase "sandbox run (start to exit)"
if [ -n "$WINESERVER" ]; then
  WINEPREFIX="$GAMEDIR/prefix" "$WINESERVER" -k 2>/dev/null || true
  WINEPREFIX="$GAMEDIR/prefix" "$WINESERVER" -w 2>/dev/null || true
fi
sleep 1

"$QROOT/reg-diff.sh" compare "$GAMEDIR" "$ALERTLOG"
# ClamAV: whatever the run changed in prefix/ and game/ (findings land in $ALERTLOG as ALERT lines)
wq_post_scan wq-scan.sh "$GAMENAME" --when run --alertlog "$ALERTLOG"
# YARA (bundled rules): the same files, so a payload the run dropped is caught by rules too
wq_post_scan wq-yara.sh "$GAMENAME" --when run --alertlog "$ALERTLOG"
wq_phase "post-run registry diff + ClamAV + YARA"
"$QROOT/summarize-run.sh" "$GAMEDIR" "$ALERTLOG" "$GAME_RC" || true
# interactive web of what the run did (processes, drops, modules, registry, network, scan hits): logs/graph-<stamp>.html
[ -f "$QROOT/wq-graph.py" ] && { python3 -I "$QROOT/wq-graph.py" "$GAMEDIR" "$ALERTLOG" || true; }

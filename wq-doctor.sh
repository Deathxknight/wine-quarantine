#!/bin/bash
# wq-doctor.sh - a quick health check that needs no GUI and no PySide6. Run it as ./wq --doctor.
# It reports what is missing or unsafe, with the fix. Exit status: 0 = nothing wrong,
# 1 = at least one problem (FAIL), 2 = only warnings. It changes nothing.
here="$(dirname "$(readlink -f "$0")")"
fails=0 warns=0

if [ -t 1 ]; then G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; D=$'\e[2m'; N=$'\e[0m'; else G='' Y='' R='' D='' N=''; fi
ok()   { printf '  %sok%s    %s\n' "$G" "$N" "$*"; }
warn() { printf '  %swarn%s  %s\n' "$Y" "$N" "$*"; warns=$((warns + 1)); }
bad()  { printf '  %sFAIL%s  %s\n' "$R" "$N" "$*"; fails=$((fails + 1)); }
note() { printf '        %s%s%s\n' "$D" "$*" "$N"; }
section() { printf '\n%s\n' "$*"; }

# config.sh refuses an untrustworthy config.local.sh; report that instead of dying
section "Setup"
if ! cfg_out="$(bash -c ". '$here/config.sh' >/dev/null 2>&1 && echo ok" 2>&1)" || [ "$cfg_out" != ok ]; then
  why="$(bash -c ". '$here/config.sh' 2>&1 >/dev/null" 2>&1 | head -n 1)"
  bad "config.sh did not load: ${why:-unknown error}"
  note "fix: chown \"\$USER\" config.local.sh && chmod go-w config.local.sh"
  printf '\n%d problem(s). Fix the above and run again.\n' "$fails"; exit 1
fi
# shellcheck source=config.sh
. "$here/config.sh" >/dev/null 2>&1
ok "config.sh loads (QROOT=$QROOT)"

case "$QROOT" in "$HOME"/*|"$HOME") bad "this folder is under your home folder; the sandbox hides \$HOME, so games cannot start from here"
  note "move it, e.g. to /mnt/wine-quarantine (see README)" ;; *) ok "folder is outside your home folder" ;; esac
[ -w "$QROOT" ] && ok "folder is writable by you" || bad "folder is not writable by you: sudo chown \"\$USER\" \"$QROOT\""

if [ -e "$QROOT/config.local.sh" ]; then ok "config.local.sh passes the ownership and permission check"; fi

section "Sandbox"
if command -v firejail >/dev/null 2>&1; then
  fj="$(firejail --version 2>/dev/null | awk 'NR==1{print $3}')"
  ok "firejail ${fj:-?}"
  # does a jail actually start? (this is what fails on locked-down kernels or a missing setuid bit)
  if firejail --quiet --noprofile --net=none -- true >/dev/null 2>&1; then ok "a sandbox starts and exits cleanly"
  else bad "firejail is installed but could not start a sandbox"
       note "check: ls -l \$(command -v firejail) should show the setuid bit (rws); on Ubuntu 24.04+ AppArmor can also block it"; fi
  case "$fj" in 0.9.[0-7]?|0.9.[0-9]|0.[0-8].*) warn "firejail $fj is old (0.9.80 or newer hides paths under \$HOME correctly)" ;; esac
else
  bad "firejail is not installed (sudo pacman -S firejail | sudo apt install firejail)"
fi
if [ -f "$QROOT/verify-sandbox.sha256" ] && command -v sha256sum >/dev/null 2>&1; then
  want="$(tr -d ' \n' < "$QROOT/verify-sandbox.sha256" | cut -c1-64)"
  have="$(sha256sum "$QROOT/verify-sandbox.sh" 2>/dev/null | cut -d' ' -f1)"
  [ -n "$want" ] && [ "$want" = "$have" ] && ok "verify-sandbox.sh matches its recorded hash" \
    || warn "verify-sandbox.sh differs from verify-sandbox.sha256 (edited, or the hash file is stale)"
fi

section "Running games"
if [ -n "${LUTRIS_UMU:-}" ] && [ -x "$LUTRIS_UMU" ]; then ok "umu-run: $LUTRIS_UMU"; else warn "umu-run not found (needed for Windows games, not for native ones)"; fi
pr="$(find_proton 2>/dev/null || true)"
if [ -n "$pr" ]; then
  case "$pr" in "$HOME"/*) bad "Proton is under your home folder ($pr); the sandbox cannot see it. Run ./install.sh to move it." ;;
    *) ok "Proton: $pr" ;; esac
else warn "no Proton build found (./install.sh can download GE-Proton)"; fi
command -v inotifywait >/dev/null 2>&1 && ok "inotifywait (live file monitor)" || warn "inotifywait missing: the live monitor cannot watch files (inotify-tools)"

section "Unpacking archives"
for t in unzip tar; do command -v "$t" >/dev/null 2>&1 && ok "$t" || warn "$t missing"; done
for t in unrar:".rar" 7z:".7z, .iso (7zz or 7za also work)" bsdtar:"fallback for .iso"; do
  b="${t%%:*}"; why="${t#*:}"
  if command -v "$b" >/dev/null 2>&1 || { [ "$b" = 7z ] && { command -v 7zz || command -v 7za; } >/dev/null 2>&1; }; then ok "$b"
  else note "$b not installed ($why)"; fi
done
free_gb="$(df -Pk "$QROOT" 2>/dev/null | awk 'NR==2{print int($4/1048576)}')"
if [ -n "$free_gb" ]; then
  if [ "$free_gb" -lt "${WQ_EXTRACT_MIN_FREE_GB:-2}" ]; then bad "only ${free_gb} GB free where games are stored"
  elif [ "$free_gb" -lt 20 ]; then warn "${free_gb} GB free where games are stored"
  else ok "${free_gb} GB free where games are stored"; fi
fi

section "Scanners (all optional)"
if command -v clamscan >/dev/null 2>&1; then
  ok "clamscan"
  for d in "${CLAM_DB_DIR:-}" /var/lib/clamav /var/lib/clamav-unofficial-sigs; do
    [ -n "$d" ] && [ -d "$d" ] || continue
    newest="$(find "$d" -maxdepth 1 \( -name '*.cvd' -o -name '*.cld' \) -printf '%T@\n' 2>/dev/null | sort -n | tail -n1)"
    if [ -n "$newest" ]; then
      age=$(( ( $(date +%s) - ${newest%.*} ) / 86400 ))
      if [ "$age" -gt 14 ]; then warn "ClamAV signatures are $age days old (sudo freshclam)"; else ok "ClamAV signatures are $age day(s) old"; fi
    fi
    break
  done
else note "clamscan not installed (antivirus scan after each run is off)"; fi
if command -v "${YARA_BIN:-yara}" >/dev/null 2>&1; then
  ok "yara"
  stamp="$QROOT/_yara-feeds/yarahub/.fetched"
  if [ -f "$stamp" ]; then
    t="$(sed -n 's/.*"fetched_epoch": *\([0-9]*\).*/\1/p' "$stamp" | head -n1)"
    [ -n "$t" ] && { age=$(( ( $(date +%s) - t ) / 86400 )); [ "$age" -gt 30 ] && warn "YARAhub rules are $age days old (./wq-yara-update.py)" || ok "YARAhub rules are $age day(s) old"; }
  else note "no YARAhub rules fetched yet (./wq-yara-update.py)"; fi
else note "yara not installed (rule scan is off)"; fi
command -v capa >/dev/null 2>&1 && ok "capa" || note "capa not installed (capability analysis is off)"
command -v diec  >/dev/null 2>&1 && ok "diec (packer detection)" || note "diec not installed (packer detection is off)"

section "The GUI"
if command -v python3 >/dev/null 2>&1; then
  ok "python3 $(python3 -c 'import platform; print(platform.python_version())')"
  python3 -c 'import PySide6' >/dev/null 2>&1 && ok "PySide6" || warn "PySide6 missing: ./wq (the window) cannot start; command-line tools still work"
else bad "python3 missing"; fi

echo
if [ "$fails" -gt 0 ]; then printf '%s%d problem(s)%s, %d warning(s).\n' "$R" "$fails" "$N" "$warns"; exit 1
elif [ "$warns" -gt 0 ]; then printf '%sNo problems%s, %d warning(s).\n' "$Y" "$N" "$warns"; exit 2
else printf '%sAll good.%s\n' "$G" "$N"; fi

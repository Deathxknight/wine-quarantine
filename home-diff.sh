#!/bin/bash
# home-diff.sh snapshot <GAMEDIR>                 -- take a pre-run snapshot
# home-diff.sh compare  <GAMEDIR> <ALERTLOG>      -- diff against it, log the results
#
# Native counterpart of reg-diff.sh. A Windows game that wants to persist writes a registry key,
# a Linux one writes a startup file. This snapshots those places in the game's $HOME
# (WQ_MONITOR_HOME, default <game>/home) plus the list of executables under game/, then reports
# what changed. It catches what the live monitor can miss: inotify queue overflow, a write racing
# the jail setup, a rename over an existing file.
#
# Like reg-diff.sh, compare takes the new state as the next baseline.

MODE="${1:-}"
GAMEDIR="${2:-}"
[ -n "$MODE" ] && [ -n "$GAMEDIR" ] || { echo "usage: home-diff.sh {snapshot|compare} <GAMEDIR> [ALERTLOG]"; exit 1; }
GAMEDIR="$(readlink -f "$GAMEDIR")"
# shellcheck source=lib-clean.sh
. "$(dirname "$(readlink -f "$0")")/lib-clean.sh" || exit 2
SNAPDIR="$GAMEDIR/.home-snapshot"
HOME_DIR="${WQ_MONITOR_HOME:-$GAMEDIR/home}"
HOME_DIR="${HOME_DIR%/}"

# single files in the home that run code at login/session start
RC_FILES=(.bashrc .bash_profile .bash_login .bash_logout .profile .zshrc .zshenv .zprofile .zlogin
          .xprofile .xinitrc .xsession .xsessionrc .pam_environment .config/fish/config.fish)
# directories where any file is persistence or a PATH/launcher hijack
PERSIST_DIRS=(.config/autostart .config/systemd/user .local/share/systemd/user .config/environment.d
              .local/bin .local/share/applications .ssh)
# the ones that are worth an ALERT (the rest are WARN)
ALERT_PREFIXES=(.config/autostart .config/systemd/user .local/share/systemd/user .config/environment.d .local/bin .ssh)

take() {   # take <outdir>
  local out="$1" f d
  mkdir -p "$out"
  {
    for f in "${RC_FILES[@]}"; do
      [ -f "$HOME_DIR/$f" ] && printf '%s  %s\n' "$(sha256sum "$HOME_DIR/$f" 2>/dev/null | cut -d' ' -f1)" "$f"
    done
    for d in "${PERSIST_DIRS[@]}"; do
      [ -d "$HOME_DIR/$d" ] || continue
      find "$HOME_DIR/$d" -type f -print0 2>/dev/null | sort -z | while IFS= read -r -d '' f; do
        printf '%s  %s\n' "$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)" "${f#"$HOME_DIR"/}"
      done
    done
  } > "$out/home.sums"
  # inventory of everything else in the game's private home (size + mtime, no hashing): the persistence list above
  # is a denylist, so without this an arbitrary write (work/data.txt) is invisible. Only for a private home: when the
  # real $HOME is exposed there is no way to tell the game's writes from everything else you did.
  if [ "${WQ_MONITOR_PRIVATE:-1}" = 1 ] && [ -d "$HOME_DIR" ]; then
    find "$HOME_DIR" -xdev \( -path "$HOME_DIR/.cache" -o -path '*/mesa_shader_cache*' -o -path '*/shader_cache' -o -path '*/GPUCache' \) -prune -o \
      -type f -printf '%P\t%s\t%T@\n' 2>/dev/null | LC_ALL=C sort > "$out/home.files"
  else
    : > "$out/home.files"
  fi
  # every file under game/ with an exec bit, or an ELF-ish name; path only, so a game updating
  # an existing binary is not noise but a newly appearing one is
  if [ -d "$GAMEDIR/game" ]; then
    find "$GAMEDIR/game" -type f \( -perm /111 -o -iname '*.so' -o -iname '*.so.*' \) -printf '%P\n' 2>/dev/null | LC_ALL=C sort > "$out/game-exec.list"
  else
    : > "$out/game-exec.list"
  fi
}

case "$MODE" in
  snapshot)
    take "$SNAPDIR"
    exit 0
    ;;

  compare)
    ALERTLOG="${3:?usage: home-diff.sh compare <GAMEDIR> <ALERTLOG>}"
    DIFFLOG="$GAMEDIR/logs/homediff-$(date +%Y%m%d-%H%M%S).log"
    mkdir -p "$GAMEDIR/logs"
    find "$GAMEDIR/logs" -maxdepth 1 -type f -name 'homediff-*.log' -mtime +"${LOG_RETENTION_DAYS:-30}" -delete 2>/dev/null || true
    RED='\033[0;31m'; YEL='\033[1;33m'; GRN='\033[0;32m'; NC='\033[0m'
    NOTE=""
    [ "${WQ_MONITOR_PRIVATE:-1}" = 1 ] || NOTE=" (home is NOT hidden: this may be another program, not the game)"
    log() {
      local level="$1" msg ts; msg="$(wq_clean_text "$2")"
      ts=$(date '+%Y-%m-%d %H:%M:%S')
      echo "[$ts] [$level] $msg" >> "$ALERTLOG"
      case "$level" in
        ALERT) printf '%b[%s] [ALERT] %s%b\n' "$RED" "$ts" "$msg" "$NC" ;;
        WARN)  printf '%b[%s] [WARN]  %s%b\n' "$YEL" "$ts" "$msg" "$NC" ;;
        INFO)  printf '%b[%s] [INFO]  %s%b\n' "$GRN" "$ts" "$msg" "$NC" ;;
      esac
    }

    if [ ! -f "$SNAPDIR/home.sums" ]; then
      log INFO "Home diff: no pre-run snapshot, nothing to compare"
      take "$SNAPDIR"
      exit 0
    fi

    NOW="$(mktemp -d)"; trap 'rm -rf "$NOW"' EXIT
    take "$NOW"

    # RC_FILES includes .config/fish/config.fish, which the .config/* rule below would only warn about
    is_rc_file() { local f; for f in "${RC_FILES[@]}"; do [ "$1" = "$f" ] && return 0; done; return 1; }
    is_alert_path() { local p; for p in "${ALERT_PREFIXES[@]}"; do case "$1" in "$p"/*) return 0 ;; esac; done; return 1; }

    # name -> hash maps
    declare -A BEFORE AFTER
    while read -r h name; do [ -n "$name" ] && BEFORE[$name]="$h"; done < "$SNAPDIR/home.sums"
    while read -r h name; do [ -n "$name" ] && AFTER[$name]="$h";  done < "$NOW/home.sums"

    FOUND=0
    for name in "${!AFTER[@]}"; do
      if [ -z "${BEFORE[$name]:-}" ]; then kind="created"
      elif [ "${BEFORE[$name]}" != "${AFTER[$name]}" ]; then kind="modified"
      else continue; fi
      # firejail copies the skeleton .zshrc/.bashrc into a private home when the jail starts, or
      # creates an empty one. That is the sandbox, not the game.
      if [ "$kind" = created ] && [[ "$name" != */* ]] && [ -f "$HOME_DIR/$name" ] && \
         { [ ! -s "$HOME_DIR/$name" ] || { [ -f "/etc/skel/$name" ] && cmp -s "$HOME_DIR/$name" "/etc/skel/$name"; }; }; then
        log INFO "Home diff: ~/$name appeared but is empty or the stock skeleton file (firejail does this), ignored"
        continue
      fi
      FOUND=1
      echo "$kind  ~/$name" >> "$DIFFLOG"
      is_rc_file "$name" && lvl=ALERT || case "$name" in
        .config/*|.local/*|.ssh/*) if is_alert_path "$name"; then lvl=ALERT; else lvl=WARN; fi ;;
        *) lvl=ALERT ;;
      esac
      log "$lvl" "Home diff: $kind ~/$name$NOTE"
    done
    for name in "${!BEFORE[@]}"; do
      [ -n "${AFTER[$name]:-}" ] && continue
      FOUND=1
      echo "removed  ~/$name" >> "$DIFFLOG"
      log WARN "Home diff: removed ~/$name"
    done

    # everything else that changed in the private home (not a persistence path: informational, listed in full in the log)
    if [ -f "$SNAPDIR/home.files" ] && { [ -s "$NOW/home.files" ] || [ -s "$SNAPDIR/home.files" ]; }; then
      declare -A FB=() FA=()
      while IFS=$'\t' read -r n sz mt; do [ -n "$n" ] && FB[$n]="$sz:$mt"; done < "$SNAPDIR/home.files"
      while IFS=$'\t' read -r n sz mt; do [ -n "$n" ] && FA[$n]="$sz:$mt"; done < "$NOW/home.files"
      HC=(); HM=(); HR=()
      for n in "${!FA[@]}"; do
        # files already reported above (persistence paths) are not listed twice
        [ -n "${AFTER[$n]:-}" ] && continue
        if [ -z "${FB[$n]:-}" ]; then HC+=("$n"); elif [ "${FB[$n]}" != "${FA[$n]}" ]; then HM+=("$n"); fi
      done
      for n in "${!FB[@]}"; do [ -z "${FA[$n]:-}" ] && [ -z "${BEFORE[$n]:-}" ] && HR+=("$n"); done
      if [ $(( ${#HC[@]} + ${#HM[@]} + ${#HR[@]} )) -gt 0 ]; then
        {
          echo "other files in the private home (not a persistence path):"
          [ "${#HC[@]}" -gt 0 ] && printf '%s\n' "${HC[@]}" | LC_ALL=C sort | while IFS= read -r n; do echo "  created   ~/$n"; done
          [ "${#HM[@]}" -gt 0 ] && printf '%s\n' "${HM[@]}" | LC_ALL=C sort | while IFS= read -r n; do echo "  modified  ~/$n"; done
          [ "${#HR[@]}" -gt 0 ] && printf '%s\n' "${HR[@]}" | LC_ALL=C sort | while IFS= read -r n; do echo "  removed   ~/$n"; done
        } >> "$DIFFLOG"
        first=""; [ $(( ${#HC[@]} + ${#HM[@]} )) -gt 0 ] && first="$(printf '%s\n' ${HC[@]+"${HC[@]}"} ${HM[@]+"${HM[@]}"} | LC_ALL=C sort | head -n1)"
        log INFO "Home diff: ${#HC[@]} other file(s) created, ${#HM[@]} modified, ${#HR[@]} removed in the private home outside the persistence paths${first:+ (first: ~/$first)}"
      fi
    elif [ "${WQ_MONITOR_PRIVATE:-1}" != 1 ]; then
      log INFO "Home diff: the real home is exposed, so writes outside the persistence paths are not inventoried"
    fi

    # new executables / libraries under game/
    NEWEXEC="$(LC_ALL=C comm -13 "$SNAPDIR/game-exec.list" "$NOW/game-exec.list")"
    if [ -n "$NEWEXEC" ]; then
      FOUND=1
      N=$(printf '%s\n' "$NEWEXEC" | grep -c '^')
      { echo "new executables under game/:"; printf '%s\n' "$NEWEXEC" | sed 's/^/  /'; } >> "$DIFFLOG"
      log WARN "Home diff: $N new executable/library file(s) under game/ (first: $(printf '%s\n' "$NEWEXEC" | head -n1)) - see $DIFFLOG"
    fi

    [ "$FOUND" -eq 0 ] && log INFO "Home unchanged vs pre-run snapshot (startup files, autostart, units, ~/.local/bin, ~/.ssh)"
    [ -f "$DIFFLOG" ] && log INFO "Home diff: details in $(basename "$DIFFLOG")"

    # accept the new state as the next baseline (same behaviour as reg-diff.sh)
    rm -rf "$SNAPDIR"; mkdir -p "$SNAPDIR"; cp -a "$NOW"/. "$SNAPDIR"/
    exit 0
    ;;

  *)
    echo "usage: home-diff.sh {snapshot|compare} <GAMEDIR> [ALERTLOG]"
    exit 1
    ;;
esac

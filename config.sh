#!/bin/bash
# Paths are autodetected where possible. To override something, put it in config.local.sh
# next to this file (gitignored) or export the variable first.

QROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# config.local.sh is sourced as shell code, and the launchers run it outside the sandbox. Anyone who can
# write to it (or swap it for a symlink) runs code as you on the next launch, so it is only loaded when it
# is a plain file that belongs to you or root and that nobody else can write. A file that fails the check
# stops the launch with the fix, instead of being skipped quietly. WQ_TRUST_CONFIG=0 turns the check off.
wq_config_trusted() {   # wq_config_trusted <file>  -> 0 if it is safe to source; prints why not on stderr
  local f="$1" owner mode gid mygid
  if [ -L "$f" ]; then echo "is a symlink" >&2; return 1; fi
  [ -f "$f" ] || { echo "is not a regular file" >&2; return 1; }
  read -r owner mode gid < <(stat -c '%u %a %g' -- "$f" 2>/dev/null) || { echo "cannot be inspected" >&2; return 1; }
  if [ "$owner" != "$(id -u)" ] && [ "$owner" != 0 ]; then echo "belongs to user id $owner" >&2; return 1; fi
  mode=$((8#$mode))
  if (( mode & 0002 )); then echo "is writable by everyone" >&2; return 1; fi
  mygid="$(id -g)"
  # group-writable is fine when the group is yours alone (Fedora and Ubuntu create files that way)
  if (( mode & 0020 )) && [ "$gid" != "$mygid" ]; then echo "is writable by group $gid" >&2; return 1; fi
  return 0
}

if [ -e "$QROOT/config.local.sh" ] || [ -L "$QROOT/config.local.sh" ]; then
  if [ "${WQ_TRUST_CONFIG:-1}" = 0 ] || _why="$(wq_config_trusted "$QROOT/config.local.sh" 2>&1)"; then
    # shellcheck source=/dev/null
    . "$QROOT/config.local.sh"
  else
    echo "FATAL: not loading $QROOT/config.local.sh: it $_why." >&2
    echo "       It runs as code, so only you or root may own or write it. Fix with:" >&2
    echo "         chown \"\$USER\" \"$QROOT/config.local.sh\" && chmod go-w \"$QROOT/config.local.sh\"" >&2
    unset _why
    return 1 2>/dev/null || exit 1
  fi
  unset _why
fi

detect_steam_root() {
  local c
  for c in "$HOME/.local/share/Steam" "$HOME/.steam/steam"; do
    [ -d "$c/compatibilitytools.d" ] && { readlink -f "$c"; return 0; }
  done
  return 1
}

detect_umu() {
  local c
  c="$(command -v umu-run 2>/dev/null || true)"
  [ -n "$c" ] && { readlink -f "$c"; return 0; }
  c="$HOME/.local/share/lutris/runtime/umu/umu-run"
  [ -x "$c" ] && { echo "$c"; return 0; }
  return 1
}

UMU_DATA="${UMU_DATA:-$QROOT/_umu-data}"
STEAM_ROOT="${STEAM_ROOT:-$(detect_steam_root || true)}"
LUTRIS_UMU="${LUTRIS_UMU:-$(detect_umu || true)}"

if ! declare -p PROTON_SEARCH_DIRS >/dev/null 2>&1; then
  PROTON_SEARCH_DIRS=( "$QROOT/_proton" )
  if [ -n "$STEAM_ROOT" ]; then PROTON_SEARCH_DIRS+=( "$STEAM_ROOT/compatibilitytools.d" ); fi
fi
PROTON_PREFERRED="${PROTON_PREFERRED:-}"

REQUIRED_BINS=(firejail inotifywait python3)

# ClamAV (wq-scan.sh): scans game/ plus prefix/ (home/ for native games) when a game is added
# and after every run. Override any of these in config.local.sh.
: "${CLAM_SCAN_ON_ADD:=1}"        # scan game/ right after Add
: "${CLAM_SCAN_AFTER_RUN:=1}"     # scan what the run changed (per game: CLAM_SCAN=0|1 in game.conf)
: "${CLAM_FULL_EVERY_DAYS:=7}"    # after-run scans only look at changed files; do a full one this often
: "${CLAM_STALE_DAYS:=7}"         # warn when the signature database is older than this
: "${CLAM_MAX_FILESIZE:=200M}"    # files above this are skipped by clamscan
: "${CLAM_SANDBOX:=1}"            # run clamscan inside a no-network firejail
: "${CLAM_USE_DAEMON:=0}"         # 1 = use clamdscan (needs a running clamd) instead of clamscan
: "${CLAM_DB_DIR:=}"              # empty = autodetect (/var/lib/clamav ...)
: "${CLAM_BIN:=}"                 # empty = clamscan (or clamdscan) from PATH; set a full path to override
: "${CLAM_EXCLUDE_REGEX:=}"       # extended regex, matching paths are not scanned

# YARA (wq-yara.sh): runs with the rule sets bundled under third_party/ before each launch and after
# each run. The ruleset is built on first use into _yara-build/. Override in config.local.sh.
: "${YARA_RULES:=$QROOT/_yara-build}"  # a folder from wq-yara-build.sh, or one rule file
: "${YARA_LEVEL:=AUTO}"                # AUTO = by severity: high-risk rule refuses the launch, medium warns, informational is quiet. WARN = log every match, ALERT = any match refuses the launch
: "${YARA_BLOCK_SCORE:=70}"             # AUTO: rules scored at least this are high-risk (signature-base scores run 40-85)
: "${YARA_WARN_SCORE:=40}"               # AUTO: rules scored at least this (and below the block score) are warnings
: "${PRESCAN_SYS32_POINTS:=5}"        # points an unlisted system32 change adds to the game's score when MONITOR_SYS32_SCORE=1 (5 = the launch limit, so one is enough to refuse the next launch)
: "${YARA_FEEDS_UPDATE:=1}"           # fetch the public YARAhub rules (abuse.ch) before scans, at most every YARAHUB_MIN_HOURS; 0 = never touch the network
: "${YARAHUB_MIN_HOURS:=24}"
: "${YARA_AUTOBUILD:=1}"               # build the bundled rules when missing or out of date (needs yarac)
: "${YARA_FULL_EVERY_DAYS:=7}"         # incremental scans look at changed files; do a full one this often
: "${YARA_MAX_FILESIZE_MB:=200}"       # larger files are skipped
: "${YARA_TIMEOUT:=300}"               # seconds before a scan is cut off
: "${YARA_HASH_CACHE:=1}"             # 1 = a file already scanned with the same rules (same SHA-256) is not scanned again; its matches are replayed from <game>/.yara-cache
: "${CAPA_HASH_CACHE:=1}"             # 1 = capa results (and capa time-outs) are remembered per file hash in <game>/.capa-cache
: "${YARA_PROGRESS_CHUNKS:=16}"      # the scan runs in this many pieces so the progress bar in wq-ui moves (each piece costs one more yara start); 1 = a single run, no bar
: "${YARA_SANDBOX:=1}"                 # run yara inside a no-network firejail
: "${YARA_EXCLUDE_REGEX=/prefix/(system|user|userdef)\.reg(\.old)?$}"   # extended regex, matching paths are not scanned. Default skips Wine's text registry files (PE rules such as Surtr hit them; reg-diff.sh covers the registry). Set to "" in config.local.sh to scan them
# capa (behaviour rules from third_party/capa-rules) is run by wq-prescan.py when the capa program is
# installed; see PRESCAN_CAPA* in wq-prescan.py. Per game: CAPA_SCAN=0|1 in game.conf.
ALERT_TERMINAL="${ALERT_TERMINAL:-}"

POLL_INTERVAL="${POLL_INTERVAL:-2}"   # a process is only inspected once seen on two polls, so this is the shortest life it can be caught in x2
# Runtime checks for Windows games (wq-livewatch.py): dropped files in AppData/Temp/ProgramData, executables loaded from a
# temporary folder, registry persistence (Run keys, IFEO, AppInit_DLLs ...), and a fast look (3x a second) for the
# suspicious programs of SUSPICIOUS_PROCS that start and exit between two regular polls. Only clear persistence signals
# are ALERT (they stop the sandbox); the rest are WARN. Per game in game.conf: LIVEWATCH=0|1,
# LIVEWATCH_CHECKS=drops,modules,registry,procs, LIVEWATCH_PROCS=warn|alert|off, LIVEWATCH_SCORE=0|1
LIVEWATCH="${LIVEWATCH:-1}"
LIVEWATCH_CHECKS="${LIVEWATCH_CHECKS:-drops,modules,registry,procs}"
LIVEWATCH_PROCS="${LIVEWATCH_PROCS:-warn}"         # what the fast process check does on a hit. alert = stop the sandbox, as the regular poll does for a process it sees twice
LIVEWATCH_SCORE="${LIVEWATCH_SCORE:-1}"            # 1 = findings add points (ALERT 5, others 1-2, each kind once) that the next pre-launch scan reads from logs/.run-score
LIVEWATCH_INTERVAL="${LIVEWATCH_INTERVAL:-3}"      # seconds between loaded-module and registry checks
# native games also run verify-sandbox.sh (generic checks) inside the jail before the game starts.
# 0 turns it off, e.g. if a check blocks a setup that is fine; the inline preflight still runs.
NATIVE_VERIFY="${NATIVE_VERIFY:-1}"
LOG_FLUSH_INTERVAL="${LOG_FLUSH_INTERVAL:-2}"
LOG_RETENTION_DAYS="${LOG_RETENTION_DAYS:-30}"

# The game inherits the launcher's environment, so a token or cloud key exported in your shell
# would be readable by it (and sent out if it has network). Variables whose NAME looks like a secret
# are removed before the sandbox starts. Extended regex, case-insensitive, matched against each
# exported name. Set WQ_ENV_SCRUB_RE="" in config.local.sh to turn it off. PULSE_COOKIE and
# XAUTHORITY are left alone on purpose, audio and X11 need them.
: "${WQ_ENV_SCRUB_RE=(^|_)(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?KEY|SESSION_?KEY)(_|$)|^(AWS|AZURE|GH|GITHUB|GITLAB|NPM|DOCKER|CLOUDFLARE|ANTHROPIC|OPENAI|HF|HUGGINGFACE|SLACK|STRIPE|TWILIO|SENTRY|VAULT|KUBE|GOOGLE_APPLICATION)_|^(SSH_AGENT_PID|GPG_AGENT_INFO|GNOME_KEYRING_CONTROL)$}"

# Session identifiers from the host desktop/service manager (Hyprland, UWSM, systemd user manager).
# Not secrets, but HYPRLAND_INSTANCE_SIGNATURE is the handle to the compositor's IPC socket, and the
# rest fingerprint the session. Removed the same way. XDG_* is deliberately not listed: the sandbox
# needs XDG_RUNTIME_DIR, and XDG_SESSION_TYPE is forced to x11 by firejail itself. Set
# WQ_ENV_SESSION_RE="" in config.local.sh to keep them.
: "${WQ_ENV_SESSION_RE=^(HYPRLAND_|UWSM_|MANAGERPID$|MANAGERPIDFDID$|SYSTEMD_EXEC_PID$|INVOCATION_ID$|MEMORY_PRESSURE_|JOURNAL_STREAM$)}"

# ======================================================================================================
# EVERY OTHER SETTING, in one place.  Everything below is commented out and shows the built-in default.
#
# How to use: copy a line into config.local.sh (next to this file, survives updates) or remove the '#'
# here, and change the value. Lines are written as `export NAME=value` so that the Python helpers
# (wq-prescan.py, wq_indicators.py, wq-yara-update.py) see them too. 1 = on, 0 = off unless it says
# otherwise. Settings already listed above (CLAM_*, YARA_*, LIVEWATCH*, POLL_INTERVAL, ...) are not
# repeated here. A per-game value in game.conf (or wq-ui) always beats a global one.
# ======================================================================================================

# --- Pre-launch scan (wq-prescan.sh / wq-prescan.py) -----------------------------------------------
# export WQ_PRESCAN=1                    # 0 = skip the whole pre-launch scan for every game
# export WQ_PRESCAN_ALLOW=0              # 1 = log everything but never refuse a launch (per game: PRESCAN_ALLOW=1)
# export PRESCAN_BLOCK_SCORE=5           # the launch is refused at this many points
# export PRESCAN_DB_BLOCK_DAYS=14        # refuse when the ClamAV signature database is older than this many days
# export PRESCAN_TIME_CAP=60             # seconds for the static walk over game/ (capa/diec have their own budget)
# export PRESCAN_HARD_TIMEOUT=300        # seconds before the whole scan is killed (raised automatically for a long CAPA_TIMEOUT)
# export PRESCAN_SANDBOX=1               # run the scanner inside the no-network helper jail; 0 = on the host (not advised)
# export PRESCAN_ELF_SKIP=               # extra regex of Linux library names the ELF string check should skip
# export PRESCAN_STRINGS_MAX_MB=32       # biggest file the string/indicator check reads
# export PRESCAN_STRINGS_BUDGET_MB=256   # total MB the string check may read per launch

# --- capa and Detect It Easy (run after the static walk, start exe first) --------------------------
# export PRESCAN_CAPA=auto               # auto = use capa when installed, 0 = never
# export PRESCAN_CAPA_BIN=               # full path to capa (empty = capa from PATH)
# export PRESCAN_CAPA_RULES=             # capa rules folder (empty = third_party/capa-rules)
# export PRESCAN_CAPA_SIGS=              # capa signatures folder (empty = third_party/capa-sigs)
# export PRESCAN_CAPA_ARGS=              # extra arguments for capa, e.g. "-v"
# export PRESCAN_DIE=auto                # Detect It Easy (diec) for packer detection: auto / 0
# export PRESCAN_DIE_BIN=                # full path to diec (empty = from PATH)
# export PRESCAN_EXTERNAL_MAX=10         # most files capa/diec look at per launch (cached answers do not count)
# export PRESCAN_EXTERNAL_BUDGET=180     # seconds of real time all capa/diec work may take per launch
# export PRESCAN_EXTERNAL_TIMEOUT=120    # seconds per file
# export PRESCAN_EXTERNAL_WORKERS=auto   # files analysed at once: a number (1-16) or auto = half the CPU cores,
#                                        #   at most 4, one per ~1.5 GB of free RAM. 1 = one at a time
# export PRESCAN_STRINGS_WORKERS=auto    # processes for the string scan of game files: a number (1-16; 1 = one at a time) or auto = half the CPU cores, at most 6
# export PRESCAN_CAPA_TIMEOUT=           # seconds per file for capa only (empty = PRESCAN_EXTERNAL_TIMEOUT)
# export PRESCAN_CAPA_MAX_MB=30          # biggest file given to capa (0 = no limit)
# (the result cache is CAPA_HASH_CACHE above)

# --- YARA extras (wq-yara.sh, see the YARA_* block above for the rest) ------------------------------
# export YARA_THREADS=auto               # yara -p threads: a number (1-99) or auto = CPU count, at most 4
# export YARA_BIN=yara                   # the yara program
# export YARAC=yarac                     # the yarac program (compiles the bundled rules)
# export YARA_FEED_TIER=INFO             # severity of an unscored rule from the YARAhub feed: INFO, MEDIUM or HIGH
# (YARA_SCAN=0 for one game goes in game.conf)

# --- ClamAV extras ---------------------------------------------------------------------------------
# export CLAM_EXTRA_ARGS="--alert-encrypted-archive=yes --detect-pua=yes"   # extra clamscan options; "" = none
# export CLAM_SCAN_WINE_RUNTIME=0        # 1 = also scan the Wine runtime files made by the first-run bootstrap (slow)

# --- Launching and the sandbox ---------------------------------------------------------------------
# export WQ_XEPHYR_SIZE=                 # size of the private X server, e.g. 1920x1080 (FJ_XEPHYR_SIZE in the profile sets it)
# export WQ_WINE_DESKTOP=                # WxH = run Wine in a virtual desktop of this size, 0 = never
# export WQ_XALIA=0                      # 1 = leave Proton's Xalia (gamepad UI helper) on
# export WQ_PROTONFIXES=0                # 1 = leave umu-protonfixes on (off by default, it only adds log noise)
# export WQ_HELPER_JAIL_STRICT=0         # 1 = refuse to run helpers (scanners, extractors) when the hardened jail is
#                                        #   unavailable, instead of falling back to a plain jail
# export WQ_NOGROUPS_STRICT=1            # 0 = a missing --nogroups effect (NVIDIA) is reported as DEGRADED, not a refusal
# export WQ_EXTRACT_SANDBOX=1            # archive extraction runs in the jail; 0 = on the host (not advised)
# export WQ_EXTRACT_TIMEOUT=02:00:00     # longest an extraction may take (hh:mm:ss)
# export WQ_EXTRACT_MAX_GB=200           # stop unpacking when the files pass this size (0 = no cap); guards against zip bombs
# export WQ_EXTRACT_MIN_FREE_GB=2        # ...or when the disk is down to this much free space (0 = no check)
# export WQ_TRUST_CONFIG=1               # 0 = load config.local.sh even if others can write it (not advised)
# export WQ_XRAY_BASELINE=1              # 0 = do not take the X-Ray file baseline before the first scan
# export WQ_LUTRIS_SYNC=1                # 0 = removing a game does not take it out of Lutris
# export MONITOR_KILL=1                  # 0 = alerts are logged but do not stop the sandbox (per game or in profile.defaults.conf)

# --- Install and display ---------------------------------------------------------------------------
# export WQ_ALLOW_UNVERIFIED_DOWNLOAD=0  # 1 = install.sh may use a download it cannot verify with a hash
# export WQ_FORCE_COLOR=                 # 1 = coloured monitor output even when not on a terminal (NO_COLOR=1 turns colour off)
# export WQ_NO_MENU=0                    # 1 = wq-ui does not add its application-menu entry
# export WQ_DEBUG_DISPLAY=0              # 1 = Proton/Wine display debug log in game/ (for "no displays" problems)
# export WQ_VERIFY_SKIP_EXTRA=           # comma list of verify-sandbox.sh checks to skip (escape hatch, weakens the check)

# --- Per game, NOT here ----------------------------------------------------------------------------
# These are read from <game>/game.conf, or from profile.defaults.conf for every game that does not set
# them, and are edited in wq-ui (Protection / Scan limits). Putting them in this file has no effect.
#   FJ_*                 every sandbox switch (FJ_NET, FJ_GAME_RO, FJ_MEMFD, FJ_MDWX, FJ_XEPHYR, ...), plus the
#                        values FJ_MEMORY_MAX, FJ_TASKS_MAX, FJ_NET_IFACE, FJ_NET_DNS_SERVER, FJ_SECCOMP_EXTRA,
#                        FJ_XEPHYR_SIZE, FJ_EXTRA_ARGS. The full list with explanations is the header of wq-ui/profile.sh.
#   PRESCAN=0|1          pre-launch scan on/off          PRESCAN_ALLOW=0|1   never refuse, only log
#   YARA_SCAN=0|1        YARA on/off                     CAPA_SCAN=0|1       capa on/off
#   CLAM_SCAN=0|1        ClamAV after runs               MONITOR_KILL=0|1    alerts stop the sandbox
#   YARA_TIMEOUT, YARA_MAX_FILESIZE_MB, CAPA_TIMEOUT, CAPA_MAX_MB, CAPA_WORKERS    scan limits for this game
#   LIVEWATCH, LIVEWATCH_CHECKS, LIVEWATCH_PROCS, LIVEWATCH_SCORE                  runtime checks for this game

# wq_clean_text / wq_clean_stream live in lib-clean.sh so that scripts which must not load all of config.sh can use them
# shellcheck source=lib-clean.sh
. "$QROOT/lib-clean.sh"

# wq_scrub_env_args: fills WQ_ENV_SCRUB with "-u NAME" pairs for `env`, one per matching variable
wq_scrub_env_args() {
  WQ_ENV_SCRUB=()
  local n
  while IFS= read -r n; do
    [[ "$n" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    if [ -n "${WQ_ENV_SCRUB_RE:-}" ] && [[ "${n^^}" =~ $WQ_ENV_SCRUB_RE ]]; then
      WQ_ENV_SCRUB+=(-u "$n")
    elif [ -n "${WQ_ENV_SESSION_RE:-}" ] && [[ "${n^^}" =~ $WQ_ENV_SESSION_RE ]]; then
      WQ_ENV_SCRUB+=(-u "$n")
    fi
  done < <(compgen -e)
  return 0
}

# HOME_BLACKLIST is relative to $HOME, BLACKLIST_PATHS takes absolute paths
declare -p HOME_BLACKLIST >/dev/null 2>&1 || HOME_BLACKLIST=()
declare -p BLACKLIST_PATHS >/dev/null 2>&1 || BLACKLIST_PATHS=()

# --seccomp.drop=LIST blocks exactly LIST: it does NOT add firejail's default blacklist (--seccomp does). The tail of
# this list (syslog ... kcmp) is the part of that default list that no game needs and that is safe for Wine/Proton:
# kernel log reads (a KASLR leak), legacy port I/O, clock stepping, fanotify and cross-process fd comparison.
# mount/umount2/ptrace/process_vm_* are left to the per-game profile on purpose: Proton's container needs mount,
# and some Wine programs read other processes' memory. The Strict preset in wq-ui puts
# ptrace,process_vm_readv,process_vm_writev into FJ_SECCOMP_EXTRA for that game (the other presets take them out).
: "${SECCOMP_DROP:=add_key,request_key,keyctl,init_module,finit_module,delete_module,kexec_load,kexec_file_load,reboot,swapon,swapoff,acct,quotactl,open_by_handle_at,perf_event_open,userfaultfd,io_uring_setup,io_uring_enter,io_uring_register,bpf,syslog,sysfs,iopl,ioperm,adjtimex,clock_adjtime,fanotify_init,kcmp}"

declare -p QUARANTINE_FIREJAIL_ARGS >/dev/null 2>&1 || QUARANTINE_FIREJAIL_ARGS=(
  --noprofile
  --net=none
  --private
  --private-tmp
  --nonewprivs
  --caps.drop=all
  --nodbus
  "--seccomp.drop=$SECCOMP_DROP"
)

# what to expose read-only for the umu-run install; system installs
# (/usr, /bin, ...) are already visible inside firejail
UMU_RO_PATH=""
if [ -n "$LUTRIS_UMU" ]; then
  case "$LUTRIS_UMU" in
    /usr/*|/bin/*|/sbin/*|/lib/*|/lib64/*) ;;
    */umu/umu-run) UMU_RO_PATH="$(dirname "$(dirname "$LUTRIS_UMU")")" ;;
    *)             UMU_RO_PATH="$LUTRIS_UMU" ;;
  esac
fi

declare -p QUARANTINE_RO_PATHS >/dev/null 2>&1 || QUARANTINE_RO_PATHS=(
  "$UMU_RO_PATH"
)

# additive: config.local.sh can set QUARANTINE_EXTRA_RO_PATHS to add paths
# without replacing the defaults above
if declare -p QUARANTINE_EXTRA_RO_PATHS >/dev/null 2>&1; then
  QUARANTINE_RO_PATHS+=("${QUARANTINE_EXTRA_RO_PATHS[@]}")
fi

declare -p QUARANTINE_STEAM_CONFIG_PATHS >/dev/null 2>&1 || QUARANTINE_STEAM_CONFIG_PATHS=()

check_deps() {
  local missing=() b
  for b in "${REQUIRED_BINS[@]}"; do
    command -v "$b" >/dev/null 2>&1 || missing+=("$b")
  done
  if [ -z "$LUTRIS_UMU" ]; then
    missing+=("umu-run not found (set LUTRIS_UMU)")
  elif [ ! -x "$LUTRIS_UMU" ]; then
    missing+=("$LUTRIS_UMU  (umu-run, not executable)")
  fi
  [ -d "$QROOT" ] || missing+=("$QROOT  (quarantine root, not a directory)")
  # firejail is a setuid-root program, so the sandbox is only as trustworthy as that binary. Before 0.9.70 an
  # unprivileged user could become root through --join (CVE-2022-31214). An unreadable version is not an error.
  local fjv
  fjv="$(firejail --version 2>/dev/null | sed -n '1s/.*[^0-9.]\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
  if [ -n "$fjv" ] && [ "$(printf '%s\n%s\n' "$fjv" 0.9.70 | sort -V | head -n1)" != "0.9.70" ]; then
    missing+=("firejail $fjv is older than 0.9.70: it runs setuid root and those versions have a local root hole (CVE-2022-31214). Update it")
  fi
  local pp ph
  pp="$(find_proton "" 2>/dev/null || true)"
  if [ -z "$pp" ]; then
    missing+=("no Proton build found (run ./install.sh)")
  else
    ph="$(readlink -f "$HOME")"
    case "$pp" in
      "$ph"/*) missing+=("Proton is under \$HOME ($pp): firejail --private hides it. Run ./install.sh to move it to $QROOT/_proton") ;;
    esac
  fi
  if [ "${#missing[@]}" -gt 0 ]; then
    {
      echo "ERROR: sandbox dependencies missing or misconfigured:"
      printf '  - %s\n' "${missing[@]}"
      echo
      echo "Set the paths in $QROOT/config.local.sh"
    } >&2
    return 1
  fi
  return 0
}

detect_parent_terminal() {
  local pid=$$ comm
  while [ -n "$pid" ] && [ "$pid" -gt 1 ]; do
    comm="$(cat "/proc/$pid/comm" 2>/dev/null)"
    case "$comm" in
      konsole)          echo konsole;        return 0 ;;
      kitty)            echo kitty;          return 0 ;;
      alacritty)        echo alacritty;      return 0 ;;
      foot)             echo foot;           return 0 ;;
      wezterm*)         echo wezterm;        return 0 ;;
      ghostty)          echo ghostty;        return 0 ;;
      xfce4-terminal)   echo xfce4-terminal; return 0 ;;
      xterm)            echo xterm;          return 0 ;;
    esac
    pid="$(awk '{ sub(/^.*\) /,""); print $2 }' "/proc/$pid/stat" 2>/dev/null)"
  done
  return 1
}

detect_terminal() {
  if [ -n "$ALERT_TERMINAL" ]; then
    command -v "$ALERT_TERMINAL" >/dev/null 2>&1 && { echo "$ALERT_TERMINAL"; return 0; }
  fi
  [ -n "${KONSOLE_VERSION:-}" ] && command -v konsole >/dev/null 2>&1 && { echo konsole; return 0; }
  local pt
  if pt="$(detect_parent_terminal)" && command -v "$pt" >/dev/null 2>&1; then
    echo "$pt"; return 0
  fi
  local t
  for t in kitty alacritty foot wezterm ghostty konsole xterm \
           x-terminal-emulator gnome-terminal xfce4-terminal; do
    command -v "$t" >/dev/null 2>&1 && { echo "$t"; return 0; }
  done
  return 1
}

# The Proton version a build would stamp into a prefix: the last word of its `version` file
# ("1760000000 UMU-Proton-10.0-4"), else the folder name.
proton_build_version() {
  local d="$1" v=""
  [ -f "$d/version" ] && v="$(head -n1 "$d/version" 2>/dev/null | awk '{print $NF}' | tr -d '\r')"
  [ -n "$v" ] || v="$(basename "$d")"
  printf '%s' "$v"
}

# The Proton version that last touched a prefix (its `version` file); empty if unknown.
prefix_proton_version() {
  local pfx="$1" f
  for f in "$pfx/version" "$pfx/pfx/version"; do
    [ -f "$f" ] && { head -n1 "$f" 2>/dev/null | awk '{print $NF}' | tr -d '\r'; return 0; }
  done
  return 1
}

# The installed Proton build that matches the version a prefix was made with, if there is one.
# Proton rewrites every builtin DLL in the prefix when the version changes (and refuses to go
# backwards), so staying on the prefix's own build avoids that completely.
find_proton_for_prefix() {
  local want d c
  want="$(prefix_proton_version "$1/prefix" 2>/dev/null || true)"
  [ -n "$want" ] || return 1
  for d in "${PROTON_SEARCH_DIRS[@]}"; do
    [ -d "$d" ] || continue
    for c in "$d"/*/toolmanifest.vdf; do
      [ -f "$c" ] || continue
      c="$(dirname "$c")"
      if [ "$(basename "$c")" = "$want" ] || [ "$(proton_build_version "$c")" = "$want" ]; then
        readlink -f "$c"; return 0
      fi
    done
  done
  return 1
}

find_proton() {
  local gamedir="${1:-}"
  if [ -n "$gamedir" ] && [ -f "$gamedir/proton.path" ]; then
    local p; p="$(head -n1 "$gamedir/proton.path" | tr -d '[:space:]')"
    if [ -n "$p" ] && [ -f "$p/toolmanifest.vdf" ]; then
      readlink -f "$p"; return 0
    fi
  fi
  if [ -n "$PROTON_PREFERRED" ] && [ -f "$PROTON_PREFERRED/toolmanifest.vdf" ]; then
    readlink -f "$PROTON_PREFERRED"; return 0
  fi
  # no explicit choice: stay on the build the prefix was created with
  if [ -n "$gamedir" ]; then
    local m; m="$(find_proton_for_prefix "$gamedir" 2>/dev/null || true)"
    [ -n "$m" ] && { echo "$m"; return 0; }
  fi
  # newest build in the first search dir that has any (version sort: 10-9 < 10-10)
  local d cand
  for d in "${PROTON_SEARCH_DIRS[@]}"; do
    [ -d "$d" ] || continue
    cand="$(for c in "$d"/*/toolmanifest.vdf; do [ -f "$c" ] && dirname "$c"; done | sort -V | tail -n1)"
    [ -n "$cand" ] || continue
    readlink -f "$cand"; return 0
  done
  return 1
}

find_wineserver() {
  local protonpath="$1"
  local c
  for c in "$protonpath/files/bin/wineserver" "$protonpath/dist/bin/wineserver"; do
    [ -x "$c" ] && { echo "$c"; return 0; }
  done
  command -v wineserver 2>/dev/null && return 0
  return 1
}

# game.conf is plain KEY=value lines. It is read as data, never sourced.
read_game_conf() {
  local conf="$1/game.conf" want="$2" k v
  [ -f "$conf" ] || return 1
  while IFS='=' read -r k v || [ -n "$k" ]; do
    if [ "$k" = "$want" ]; then
      printf '%s' "${v%$'\r'}"
      return 0
    fi
  done < "$conf"
  return 1
}

# exe path must be relative to game/ and stay inside it
valid_exe_rel() {
  case "$1" in
    ""|/*|..|../*|*/..|*/../*|*$'\n'*|*$'\r'*) return 1 ;;
  esac
  return 0
}

# EXE= is relative to game/ unless it starts with @prefix/, which means "inside the Wine prefix"
# (where an installer puts what it installs). wq_exe_root prints the folder, wq_exe_rel the path in it.
# wq-ui/wq_core.py has the same two rules (exe_root).
wq_exe_root() {
  case "$2" in
    @prefix/*) printf '%s/prefix' "$1" ;;
    *)         printf '%s/game' "$1" ;;
  esac
}
wq_exe_rel() {
  case "$1" in
    @prefix/*) printf '%s' "${1#@prefix/}" ;;
    *)         printf '%s' "$1" ;;
  esac
}

build_blacklist_args() {
  local h; h="${HOME:?HOME not set}"
  local p full
  for p in "${HOME_BLACKLIST[@]}"; do
    full="$h/$p"
    [ -e "$full" ] || continue
    printf -- '--blacklist=%s\n' "$(readlink -f "$full")"
  done
  for p in "${BLACKLIST_PATHS[@]}"; do
    [ -e "$p" ] || continue
    printf -- '--blacklist=%s\n' "$(readlink -f "$p")"
  done
}

# only game/ and prefix/ are writable. game.conf, logs and the registry
# snapshots stay outside the sandbox.
build_whitelist_args() {
  local gamedir="$1" umudata="$2"
  local qroot; qroot="$(readlink -f "$QROOT")"
  local p f sub

  for sub in game prefix; do
    [ -d "$gamedir/$sub" ] || continue
    printf -- '--whitelist=%s\n' "$(readlink -f "$gamedir/$sub")"
    printf -- '--read-write=%s\n' "$(readlink -f "$gamedir/$sub")"
  done

  if [ -d "$umudata" ]; then
    printf -- '--whitelist=%s\n' "$(readlink -f "$umudata")"
    printf -- '--read-write=%s\n' "$(readlink -f "$umudata")"
  fi

  # _join-inside.sh: what the Shell / CMD buttons run INSIDE the jail (firejail --join). It must sit in the launcher
  # root: a file in a subfolder gets a 0400 placeholder folder around it in the jail and cannot be read.
  for f in verify-sandbox.sh verify-sandbox.sha256 _umu-run-wrapper _join-inside.sh; do
    [ -f "$qroot/$f" ] || continue
    printf -- '--whitelist=%s\n' "$qroot/$f"
    printf -- '--read-only=%s\n' "$qroot/$f"
  done

  local pp
  pp="$(find_proton "$gamedir" 2>/dev/null || true)"
  if [ -n "$pp" ] && [ -d "$pp" ]; then
    printf -- '--whitelist=%s\n' "$pp"
    printf -- '--read-only=%s\n' "$pp"
  fi
  for p in "${QUARANTINE_RO_PATHS[@]}"; do
    [ -e "$p" ] || continue
    printf -- '--whitelist=%s\n' "$(readlink -f "$p")"
    printf -- '--read-only=%s\n' "$(readlink -f "$p")"
  done

  for p in "${QUARANTINE_STEAM_CONFIG_PATHS[@]}"; do
    [ -e "$p" ] || continue
    printf -- '--whitelist=%s\n' "$(readlink -f "$p")"
    printf -- '--read-only=%s\n' "$(readlink -f "$p")"
  done
}

# term_run <terminal> <title> <class|""> <cmd> [args...]
# Terminals disagree on how to set a title/class and how to pass the command.
term_run() {
  local term="$1" title="$2" class="$3"; shift 3
  case "$(basename "$term")" in
    xterm|uxterm)    "$term" -T "$title" ${class:+-class "$class"} -e "$@" ;;
    konsole)         "$term" -p "tabtitle=$title" -e "$@" ;;
    kitty)           "$term" --title "$title" ${class:+--class "$class"} "$@" ;;
    foot)            "$term" --title "$title" ${class:+--app-id "$class"} "$@" ;;
    alacritty)       "$term" --title "$title" ${class:+--class "$class"} -e "$@" ;;
    ghostty)         "$term" --title="$title" -e "$@" ;;
    wezterm)         "$term" start ${class:+--class "$class"} -- "$@" ;;
    gnome-terminal)  "$term" --title="$title" -- "$@" ;;
    xfce4-terminal)  "$term" --title "$title" -x "$@" ;;
    *)               "$term" -T "$title" -e "$@" ;;   # x-terminal-emulator and anything unknown
  esac
}

# Each game's launch-quarantine.sh is a thin wrapper that works everything out from its own
# location, so fixing the launcher never means rewriting per-game files. Defined once here and
# used by new-quarantine.sh, wq-ui/new-native.sh and update-launchers.sh.
wq_launcher_text() {   # wq_launcher_text <windows|native>
  local core='_launch-core.sh'
  [ "${1:-}" = native ] && core='wq-ui/_launch-native.sh'
  printf '%s\n' '#!/bin/bash' \
    'D="$(dirname "$(readlink -f "$0")")"' \
    "exec \"\$(dirname \"\$D\")/$core\" \"\$(basename \"\$D\")\""
}

# wq-ui integration: per-game firejail profiles
if [ -f "$QROOT/wq-ui/profile.sh" ]; then
    # shellcheck source=/dev/null
    . "$QROOT/wq-ui/profile.sh"
fi

# wq_post_scan <script> <args...>: run a post-run scan (wq-scan.sh, wq-yara.sh). Exit 0 (clean) and 1 (findings,
# already logged by the script) are normal. Anything else (not executable, missing, crashed) means the scan
# never produced a result: say so in the alert log, so the run summary cannot read CLEAN with a scan missing.
wq_post_scan() {
  local script="$1" rc=0 msg; shift
  "$QROOT/$script" "$@" || rc=$?
  case "$rc" in 0|1) return 0 ;; esac
  msg="$script did not complete (exit $rc): no result from it for this run. Check it exists and is executable (chmod +x $QROOT/$script)"
  msg="$(wq_clean_text "$msg")"
  printf 'wq: %s\n' "$msg" >&2
  [ -n "${ALERTLOG:-}" ] && printf '[%s] [WARN] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$ALERTLOG"
  return 0
}

# Live status of a running scan, for the progress bar in wq-ui's Monitor tab. capa and YARA can run for minutes
# without printing a line, so the log looks stuck: this says what they are doing and how far along they are.
#   wq_progress <logdir> <phase> <done> <total> <label> [item_start_epoch [item_limit_seconds]]
#   wq_progress_end <logdir>
# One tab-separated line in <logdir>/.scan-progress, replaced as a whole on every update:
#   v1  phase  done  total  label  phase_start  item_start  item_limit  pid
# phase is static|capa|die|yara. done/total are in any unit (total 0 = unknown, the bar just shows activity).
# item_start/item_limit are for one slow item (a capa file), so the bar can move while it runs. pid is the
# writing script: wq-ui hides the bar once that process is gone, so a killed scan cannot leave it stuck.
# The label can hold file names the game chose: it is cleaned here, and wq-ui shows it as plain text.
wq_progress() {
  local dir="$1" phase="$2" done_="${3:-0}" total="${4:-0}" label="${5:-}" istart="${6:-0}" limit="${7:-0}" now n
  [ -d "$dir" ] || return 0
  now="$(date +%s)"
  for n in done_ total istart limit; do [[ "${!n}" =~ ^[0-9]{1,18}$ ]] || printf -v "$n" '%s' 0; done
  if [ "${_WQP_PHASE:-}" != "$phase" ]; then _WQP_PHASE="$phase"; _WQP_T0="$now"; fi
  label="$(wq_clean_text "$label")"; label="${label//[$'\t\r\n']/ }"; label="${label:0:120}"
  printf 'v1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$phase" "$done_" "$total" "${label:--}" "$_WQP_T0" "$istart" "$limit" "$$" \
    > "$dir/.scan-progress.$$" 2>/dev/null && mv -f "$dir/.scan-progress.$$" "$dir/.scan-progress" 2>/dev/null
  return 0
}
wq_progress_end() { rm -f "$1/.scan-progress" "$1/.scan-progress.$$" 2>/dev/null; _WQP_PHASE=""; return 0; }

#!/bin/bash
# install.sh - checks requirements, fixes the common setup problems, creates ./wq
# Safe to re-run. Works on a fresh machine: clone, run, done.
set -u
QROOT="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
cd "$QROOT" || exit 1

ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31m✗\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m⚠\033[0m %s\n' "$*"; }
ask()  { local a; read -r -p "$1 [y/N] " a; [[ $a =~ ^[Yy] ]]; }

echo "wine-quarantine setup"
echo

# 1. location
echo "Location"
H="$(readlink -f "$HOME")"; R="$(readlink -f "$QROOT")"
case "$R" in
  "$H"|"$H"/*)
    bad "$R is inside your home folder. firejail --private hides it."
    DEST=/mnt/wine-quarantine
    if [ -f "$DEST/install.sh" ] && [ -f "$DEST/_launch-core.sh" ] && [ -d "$DEST/wq-ui" ]; then
      # Already installed: update that copy from this checkout instead of refusing.
      ok "wine-quarantine is already installed at $DEST"
      if ask "  Update it from this checkout (keeps your games, settings, Proton and rule downloads)?"; then
        EXC=(--exclude=.git --exclude=./config.local.sh --exclude=./profile.defaults.conf --exclude=./_proton
             --exclude=./_umu-data --exclude=./_umu-cache --exclude=./_yara-build --exclude=./_yara-feeds
             --exclude=./_sandbox-test --exclude=./.sandbox-tests --exclude=./.wq-netfilter)
        for g in "$R"/*/; do [ -f "${g}game.conf" ] && EXC+=("--exclude=./$(basename "$g")"); done   # never copy a game folder over
        ( cd "$R" && tar --anchored "${EXC[@]}" -cf - . ) | ( cd "$DEST" && tar --no-same-owner -xf - ) \
          || { bad "update failed"; exit 1; }
        ok "updated $DEST"
        exec "$DEST/install.sh"
      fi
      echo "    Run it from there instead:  $DEST/install.sh"
      exit 0
    fi
    if ask "  Move this checkout to $DEST now (needs sudo)?"; then
      if [ -e "$DEST" ] && [ -n "$(ls -A "$DEST" 2>/dev/null)" ]; then
        bad "$DEST exists but is not a wine-quarantine install. Move or empty it, or pick another place."; exit 1
      fi
      sudo mkdir -p "$DEST" && sudo chown "$USER" "$DEST" && cp -a "$R/." "$DEST/" \
        || { bad "copy failed"; exit 1; }
      ok "copied to $DEST (you can delete $R afterwards)"
      exec "$DEST/install.sh"
    fi
    echo "    Or do it yourself:"
    echo "      sudo mkdir /mnt/wine-quarantine && sudo chown \$USER /mnt/wine-quarantine"
    echo "      git clone <repo url> /mnt/wine-quarantine && /mnt/wine-quarantine/install.sh"
    exit 1 ;;
  *) ok "$R (outside \$HOME)" ;;
esac

# 2. packages
echo; echo "Packages"
UMU_PKG=""; QTWEB=""; PIPX_PKG=pipx
if   command -v pacman >/dev/null; then PM="sudo pacman -S --needed"; PY=python;  QT=pyside6;                 EXTRA_7Z=p7zip;       UMU_PKG=umu-launcher; QTWEB=qt6-webengine; PIPX_PKG=python-pipx
elif command -v apt    >/dev/null; then PM="sudo apt install";        PY=python3; QT=python3-pyside6.qtwidgets; EXTRA_7Z=p7zip-full;                       QTWEB=python3-pyside6.qtwebenginewidgets
elif command -v dnf    >/dev/null; then PM="sudo dnf install";        PY=python3; QT=python3-pyside6;         EXTRA_7Z=p7zip;       UMU_PKG=umu-launcher; QTWEB=qt6-qtwebengine
else PM=""; fi

missing=()
need() { if command -v "$1" >/dev/null 2>&1; then ok "$1"; else bad "$1 missing"; missing+=("$2"); fi; }
need firejail firejail
if command -v umu-run >/dev/null 2>&1 && [ "$(head -c2 "$(command -v umu-run)")" != "PK" ]; then
  ok "umu-run ($(command -v umu-run))"
else
  warn "umu-run not found or is a ZIP archive (not executable)"
  if [ -n "$UMU_PKG" ]; then missing+=("$UMU_PKG")
  else echo "    Install umu-launcher from: https://github.com/Open-Wine-Components/umu-launcher/releases"; fi
fi
need inotifywait inotify-tools
need python3 "${PY:-python3}"
need curl curl
need unzip unzip
if command -v 7z >/dev/null || command -v 7zz >/dev/null || command -v 7za >/dev/null; then ok 7z; else warn "7z missing (optional)"; missing+=("${EXTRA_7Z:-p7zip}"); fi
command -v unrar >/dev/null && ok unrar || warn "unrar missing (optional)"
command -v Xephyr >/dev/null && ok "Xephyr (optional)" || warn "Xephyr missing (optional, only for isolated X11)"
if command -v clamscan >/dev/null; then ok "clamscan (optional, scans games on add and after runs)"
else warn "clamscan missing (optional: scans games on add and after runs)"; missing+=("clamav"); fi
if python3 -c 'import PySide6.QtWidgets' 2>/dev/null; then ok "PySide6"; else bad "PySide6 missing (needed for the UI)"; missing+=("${QT:-PySide6}"); fi
# Qt WebEngine shows the run report inside the window (Report tab). Without it the report opens in your browser instead.
if python3 -c 'import PySide6.QtWebEngineWidgets' 2>/dev/null; then ok "Qt WebEngine (Report tab)"
else
  warn "Qt WebEngine for PySide6 missing (the Report tab falls back to your browser)"
  [ -n "$QTWEB" ] && missing+=("$QTWEB")
fi
# YARA scans a game's files against the bundled rules before launch and after a run (needs yara and yarac)
if command -v yara >/dev/null && command -v yarac >/dev/null; then ok "yara (scans files against the bundled rules)"
else warn "yara missing (the YARA scan is skipped without it)"; missing+=("yara"); fi
# capa reports what a program can do (Detect It Easy-style behaviour scan). Packaged on Arch; elsewhere it comes from pipx.
CAPA_VIA_PIPX=0
if command -v capa >/dev/null; then ok "capa (behaviour scan)"
else
  warn "capa missing (the capa behaviour scan is skipped without it)"
  if command -v pacman >/dev/null && pacman -Si capa >/dev/null 2>&1; then missing+=("capa")
  else
    CAPA_VIA_PIPX=1
    command -v pipx >/dev/null 2>&1 || { [ -n "$PM" ] && missing+=("$PIPX_PKG"); }
  fi
fi

if [ "${#missing[@]}" -gt 0 ]; then
  echo
  if [ -n "$PM" ]; then
    echo "  Missing: ${missing[*]}"
    echo "  Command: $PM ${missing[*]}"
    ask "  Run it now?" && $PM "${missing[@]}"
  else
    echo "  Unknown package manager. Install: ${missing[*]}"
  fi
fi

# ClamAV needs a signature database before it can scan anything
if command -v clamscan >/dev/null; then
  if "$QROOT/wq-scan.sh" --check 2>/dev/null | grep -q '^database: none'; then
    warn "ClamAV has no signature database yet"
    ask "  Run 'sudo freshclam' now (needs internet)?" && sudo freshclam
  fi
fi

# YARA and capa use the rule sets bundled under third_party/. Both are optional: without the
# program the check is skipped with a note in the run log.
# capa is not in every distro's repositories: install it with pipx (it keeps capa out of the system Python)
if [ "$CAPA_VIA_PIPX" = 1 ] && ! command -v capa >/dev/null 2>&1; then
  if command -v pipx >/dev/null 2>&1; then
    if ask "  Install capa now with 'pipx install flare-capa'?"; then
      if pipx install flare-capa; then
        ok "capa installed"
        case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) warn "$HOME/.local/bin is not in your PATH: run 'pipx ensurepath', then log in again" ;; esac
      else bad "pipx could not install flare-capa"; fi
    else echo "    Later:  pipx install flare-capa"; fi
  else
    echo "    capa: install pipx, then  pipx install flare-capa   (or a release binary: github.com/mandiant/capa/releases)"
  fi
fi
command -v yara >/dev/null && command -v yarac >/dev/null || echo "    yara is still missing: install the 'yara' package, the YARA scan is skipped until then"

# 3. Proton
# Steam isn't needed. Proton goes in $QROOT/_proton (outside $HOME, no sudo needed).
# firejail --private empties $HOME, so a Proton under it is invisible to umu
# ("toolmanifest.vdf not found").
echo; echo "Proton"
res()    { bash -c 'cd "$1" && source ./config.sh >/dev/null 2>&1 && shift && "$@"' _ "$QROOT" "$@"; }   # run a config.sh function
resvar() { bash -c 'cd "$1" && source ./config.sh >/dev/null 2>&1 && printf "%s" "${!2-}"' _ "$QROOT" "$1"; }   # print a config.sh variable
PDIR="$QROOT/_proton"

# drop settings written by older versions of this script
if [ -f config.local.sh ]; then
  # only the exact line old versions wrote; QUARANTINE_EXTRA_RO_PATHS is also a setting people add themselves
  sed -i '/^QUARANTINE_EXTRA_RO_PATHS=("\/opt\/proton")[[:space:]]*$/d' config.local.sh
  if grep -q "^PROTON_PREFERRED=.*$H" config.local.sh 2>/dev/null; then sed -i '/^PROTON_PREFERRED=/d' config.local.sh; fi
fi

PROTON="$(res find_proton)"
in_home() { case "$1" in "$H"/*) return 0 ;; *) return 1 ;; esac; }

fetch_ge_proton() {   # download + sha512-verify the latest GE-Proton into $PDIR
  local tmp url sum
  tmp="$(mktemp -d)" || return 1
  mapfile -t U < <(python3 - <<'PY'
import json, urllib.request
r = json.load(urllib.request.urlopen(
    "https://api.github.com/repos/GloriousEggroll/proton-ge-custom/releases/latest", timeout=30))
import platform, sys
a = {x["name"]: x["browser_download_url"] for x in r["assets"]}
want = "aarch64" if platform.machine() in ("aarch64", "arm64") else "x86_64"
def arch(n):
    return "aarch64" if ("aarch64" in n or "arm64" in n) else "x86_64"
t = next((n for n in a if n.endswith(".tar.gz") and arch(n) == want), None)
if t is None:
    sys.exit("no %s GE-Proton tarball in the latest release" % want)
s = t[:-7] + ".sha512sum"
print(a[t]); print(a.get(s, ""))
PY
  ) || { bad "could not query GitHub for the latest GE-Proton"; rm -rf "$tmp"; return 1; }
  url="${U[0]:-}"; sum="${U[1]:-}"
  # the API reply is data from the network: only the project's own GitHub release assets are fetched
  local base="https://github.com/GloriousEggroll/proton-ge-custom/releases/download/"
  case "$url" in "$base"*) ;; *) bad "unexpected download address, refusing: ${url:0:120}"; rm -rf "$tmp"; return 1 ;; esac
  case "$sum" in ""|"$base"*) ;; *) bad "unexpected checksum address, refusing: ${sum:0:120}"; rm -rf "$tmp"; return 1 ;; esac
  local CURL=(curl --proto '=https' --proto-redir '=https' --tlsv1.2)
  [ -n "$url" ] || { bad "no GE-Proton tarball found in the latest release"; rm -rf "$tmp"; return 1; }
  echo "  downloading $(basename "$url") (~500MB)"
  "${CURL[@]}" -fL --progress-bar -o "$tmp/$(basename "$url")" "$url" || { bad "download failed"; rm -rf "$tmp"; return 1; }
  if [ -n "$sum" ] && "${CURL[@]}" -fsSL -o "$tmp/sum" "$sum"; then
    ( cd "$tmp" && grep -qF -- "$(basename "$url")" sum && sha512sum -c sum >/dev/null 2>&1 ) && ok "checksum verified" \
      || { bad "checksum mismatch, refusing to install"; rm -rf "$tmp"; return 1; }
  else
    # fail closed: an unverifiable download is not installed unless the user says so explicitly
    if [ "${WQ_ALLOW_UNVERIFIED_DOWNLOAD:-0}" != 1 ]; then
      bad "no checksum published for this release: refusing to install an unverified download"
      echo "      (set WQ_ALLOW_UNVERIFIED_DOWNLOAD=1 to install it anyway)"
      rm -rf "$tmp"; return 1
    fi
    warn "no checksum published for this release, installing unverified (WQ_ALLOW_UNVERIFIED_DOWNLOAD=1)"
  fi
  mkdir -p "$PDIR" && tar -xf "$tmp/$(basename "$url")" -C "$PDIR" --no-same-owner --no-same-permissions; local rc=$?
  rm -rf "$tmp"; return $rc
}

if [ -z "$PROTON" ] || in_home "$PROTON"; then
  if [ -n "$PROTON" ]; then
    warn "Proton is under your home folder: $PROTON"
    echo "    firejail --private hides it inside the sandbox."
    if ask "  Copy it to $PDIR (no sudo)?"; then
      mkdir -p "$PDIR" && cp -a "$PROTON" "$PDIR/" && ok "copied (the old copy in your home folder can be deleted)"
    fi
  else
    bad "no Proton build found"
    LOCAL_TGZ="$(ls -t "$HOME"/Downloads/GE-Proton*.tar.gz 2>/dev/null | head -n1 || true)"
    if [ -n "$LOCAL_TGZ" ] && ask "  Install $(basename "$LOCAL_TGZ") from ~/Downloads into $PDIR?"; then
      mkdir -p "$PDIR" && tar -xf "$LOCAL_TGZ" -C "$PDIR" --no-same-owner --no-same-permissions && ok "extracted"
    elif ask "  Download the latest GE-Proton from GitHub into $PDIR?"; then
      fetch_ge_proton && ok "installed"
    else
      echo "    Manual install:"
      echo "      mkdir -p \"$PDIR\""
      echo "      tar -xf ~/Downloads/GE-Proton*.tar.gz -C \"$PDIR\""
    fi
  fi
  PROTON="$(res find_proton)"
fi

if [ -z "$PROTON" ]; then bad "still no Proton build; fix this and re-run"
elif in_home "$PROTON"; then bad "Proton is still under \$HOME ($PROTON); the sandbox cannot see it"
else ok "Proton: $PROTON"; fi

UMU="$(resvar LUTRIS_UMU)"
if [ -n "$UMU" ] && [ -x "$UMU" ]; then ok "umu-run: $UMU"
else bad "umu-run not found. Install umu-launcher or set LUTRIS_UMU in config.local.sh"; fi

# 4. umu runtime (one-time download)
echo; echo "umu runtime"
UMU_DATA="$QROOT/_umu-data"
mkdir -p "$UMU_DATA/umu"
ARCH="$(uname -m)"
if [ "$ARCH" = x86_64 ]; then rm -rf "$UMU_DATA/umu"/steamrt*arm64* "$UMU_DATA/umu"/steamrt*aarch64* 2>/dev/null; fi
rt_dir() {   # first runtime folder that matches this CPU
  local d
  for d in "$UMU_DATA/umu"/steamrt*; do
    [ -d "$d" ] || continue
    case "$d" in
      *arm64*|*aarch64*) [ "$ARCH" = x86_64 ] && continue ;;
    esac
    echo "$d"; return 0
  done
  return 1
}
if RT="$(rt_dir)"; then
  ok "already downloaded ($(basename "$RT"))"
elif [ -z "$UMU" ] || [ ! -x "$UMU" ]; then
  warn "skipped, umu-run not found (see above)"
elif [ -z "$PROTON" ] || in_home "$PROTON"; then
  warn "skipped, it needs a usable Proton build first (see above)"
else
  echo "  downloading (about 200MB, once, needs internet). umu prints its own progress:"
  echo
  PRIME_PFX="$(mktemp -d)"
  # a script or binary runs as itself; python3 is only for a zipapp / plain .py umu-run
  if [ "$(head -c2 "$UMU" 2>/dev/null)" = "#!" ] || head -c4 "$UMU" 2>/dev/null | grep -q 'ELF'; then UMU_CMD=("$UMU"); else UMU_CMD=(python3 "$UMU"); fi
  XDG_DATA_HOME="$UMU_DATA" WINEPREFIX="$PRIME_PFX" PROTONPATH="$PROTON" GAMEID=umu-default "${UMU_CMD[@]}" /bin/true
  rc=$?
  rm -rf "$PRIME_PFX"
  echo
  if [ "$rc" -eq 0 ] && RT="$(rt_dir)"; then ok "umu runtime ready ($(basename "$RT"))"
  else
    bad "umu runtime setup failed (exit code $rc). Check your connection and Proton architecture, then run install.sh again."
    # A half-downloaded runtime folder would make the next run (and the launcher) think it is done.
    if RT="$(rt_dir)" && ask "  Remove the possibly incomplete runtime ($(basename "$RT")) so the next run starts clean?"; then
      rm -rf "$UMU_DATA/umu"/steamrt*
    fi
  fi
fi

# 5. integration + launcher
echo; echo "wq-ui"
if grep -q "wq-ui integration" _launch-core.sh 2>/dev/null; then ok "integration already applied"
else echo "  applying integration..."; python3 wq-ui/integrate.py && ok "integration applied"; fi

cat > wq <<'WQ'
#!/bin/bash
exec python3 "$(dirname "$(readlink -f "$0")")/wq-ui/wq_ui.py" "$@"
WQ
chmod +x wq
ok "created ./wq"

if ask "  Add an application-menu entry (with the logo)?"; then
  if bash wq-ui/install-menu.sh >/dev/null; then ok "menu entry and icons added"
  else bad "could not add the menu entry. Run wq-ui/install-menu.sh by hand to see why."; fi
fi

# 6. network logging
# The sandbox has its own network namespace, and the kernel only writes netfilter LOG lines from
# namespaces other than the host's if net.netfilter.nf_log_all_netns=1. Without it the Network tab
# stays empty even though connections happen. Opt-in because it's system-wide and also lets other
# containers write into the host kernel log.
echo; echo "Network logging (Network tab)"
NFKEY=/proc/sys/net/netfilter/nf_log_all_netns
if [ "$(cat "$NFKEY" 2>/dev/null)" = 1 ]; then
  ok "net.netfilter.nf_log_all_netns = 1"
else
  warn "net.netfilter.nf_log_all_netns is not 1, so the Network tab cannot show connection attempts"
  echo "    (the connection filter itself works either way; only the live log is affected)"
  if ask "  Enable it now and keep it across reboots (needs sudo)?"; then
    # the logger module has to be loaded for the sysctl to exist; on older kernels
    # it has another name, so a failed modprobe is not fatal
    if sudo modprobe nf_log_syslog 2>/dev/null; then
      printf '%s\n' nf_log_syslog | sudo tee /etc/modules-load.d/wq.conf >/dev/null
    fi
    if printf '%s\n' 'net.netfilter.nf_log_all_netns = 1' | sudo tee /etc/sysctl.d/99-wq.conf >/dev/null \
       && sudo sysctl -q -w net.netfilter.nf_log_all_netns=1; then
      ok "enabled (saved in /etc/sysctl.d/99-wq.conf)"
    else
      bad "could not enable it. Run by hand: sudo sysctl -w net.netfilter.nf_log_all_netns=1"
    fi
  else
    echo "    Later, by hand:"
    echo "      sudo sysctl -w net.netfilter.nf_log_all_netns=1"
    echo "      echo 'net.netfilter.nf_log_all_netns = 1' | sudo tee /etc/sysctl.d/99-wq.conf"
  fi
fi

# 7. final check
echo; echo "Final check"
if bash -c 'cd "$1" && source ./config.sh && check_deps' _ "$QROOT"; then
  ok "all dependencies satisfied"
  echo
  echo "Next:"
  echo "  ./wq                                   open the UI (Debug button = setup check + report)"
  echo "  ./new-quarantine.sh \"My Game\" ~/Downloads/mygame.zip"
else
  bad "setup is not complete, see the list above"; exit 1
fi

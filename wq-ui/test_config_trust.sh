#!/bin/bash
# config.local.sh is sourced as code, so config.sh must refuse a file others could have written.
SRC="$(cd "$(dirname "$0")/.." && pwd)"
pass=0 fail=0
eq() { if [ "$2" = "$3" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: $1 (got '$2', want '$3')"; fi; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cp "$SRC/config.sh" "$SRC/wq-doctor.sh" "$T/"; : > "$T/lib-clean.sh"
cd "$T" || exit 1
probe() { bash -c '. ./config.sh 2>/dev/null; echo "${WQ_PROBE:-none}"' 2>/dev/null; }

echo 'export WQ_PROBE=loaded' > config.local.sh
chmod 600 config.local.sh;  eq "owner-only file loads" "$(probe)" loaded
chmod 644 config.local.sh;  eq "644 loads" "$(probe)" loaded
chmod 664 config.local.sh;  eq "group-writable by your own group loads" "$(probe)" loaded
chmod 666 config.local.sh;  eq "world-writable is refused" "$(probe)" none
chmod 602 config.local.sh;  eq "other-writable (602) is refused" "$(probe)" none
chmod 644 config.local.sh

if [ "$(id -u)" = 0 ]; then
  chown 12345 config.local.sh; eq "file owned by someone else is refused" "$(probe)" none
  chown 0 config.local.sh
  chgrp 12345 config.local.sh; chmod 664 config.local.sh
  eq "writable by a foreign group is refused" "$(probe)" none
  chgrp 0 config.local.sh; chmod 644 config.local.sh
fi

rm config.local.sh; echo 'export WQ_PROBE=viasymlink' > real.sh; ln -s real.sh config.local.sh
eq "a symlink is refused" "$(probe)" none
eq "WQ_TRUST_CONFIG=0 is the way around it" "$(WQ_TRUST_CONFIG=0 bash -c '. ./config.sh 2>/dev/null; echo "${WQ_PROBE:-none}"')" viasymlink

# a refusal says what to do, and a launcher that sources config.sh with set -e stops
rm config.local.sh; echo 'export WQ_PROBE=x' > config.local.sh; chmod 666 config.local.sh
msg="$(bash -c '. ./config.sh' 2>&1 >/dev/null | tr '\n' ' ')"
case "$msg" in *"writable by everyone"*"chmod go-w"*) eq "message names the problem and the fix" 1 1 ;; *) eq "message names the problem and the fix" "$msg" "...writable by everyone...chmod go-w..." ;; esac
bash -c 'set -euo pipefail; source ./config.sh 2>/dev/null || exit 42; exit 0'; eq "launcher-style source fails" "$?" 42

# no config.local.sh at all is normal
rm -f config.local.sh; eq "no file: loads fine" "$(bash -c '. ./config.sh 2>/dev/null; echo $?')" 0

# the doctor explains a refusal instead of crashing
echo 'export WQ_PROBE=x' > config.local.sh; chmod 666 config.local.sh
out="$(bash ./wq-doctor.sh 2>&1)"; rc=$?
eq "doctor exits 1" "$rc" 1
case "$out" in *"config.sh did not load"*"writable by everyone"*) eq "doctor explains why" 1 1 ;; *) eq "doctor explains why" "$out" "...did not load...writable by everyone..." ;; esac

echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]

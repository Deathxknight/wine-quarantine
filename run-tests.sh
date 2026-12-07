#!/bin/bash
# Run every test in the project and print one line per test plus a summary.
#   ./run-tests.sh            run all tests
#   ./run-tests.sh core xray  run only tests whose name contains one of the words
# A test that needs PySide6 is skipped (not failed) when PySide6 is not installed.
# WQ_TEST_TIMEOUT=seconds caps each test (default 300). Exit status is 0 when nothing failed, 1 otherwise.
here="$(dirname "$(readlink -f "$0")")"
cd "$here" || exit 1

have_qt=0
python3 -c 'import PySide6' >/dev/null 2>&1 && have_qt=1

tests=(test_livewatch.py wq-ui/test_*.py wq-ui/test_*.sh)
pass=0 fail=0 skip=0
failed=()

for t in "${tests[@]}"; do
  [ -f "$t" ] || continue
  if [ "$#" -gt 0 ]; then
    match=0
    for w in "$@"; do case "$t" in *"$w"*) match=1 ;; esac; done
    [ "$match" = 1 ] || continue
  fi

  # Qt tests import PySide6 or run the offscreen platform.
  if [ "$have_qt" = 0 ] && grep -q -E '^[[:space:]]*(from|import) PySide6|QT_QPA_PLATFORM' "$t" 2>/dev/null; then
    printf '  SKIP  %s (needs PySide6)\n' "$t"
    skip=$((skip + 1))
    continue
  fi

  case "$t" in
    *.py) cmd=(python3 "$(basename "$t")") ;;
    *)    cmd=(bash "$(basename "$t")") ;;
  esac

  log="$(mktemp)"
  if (cd "$(dirname "$t")" && timeout "${WQ_TEST_TIMEOUT:-300}" "${cmd[@]}") >"$log" 2>&1; then
    printf '  PASS  %s\n' "$t"
    pass=$((pass + 1))
  else
    printf '  FAIL  %s\n' "$t"
    tail -n 8 "$log" | sed 's/^/        | /'
    fail=$((fail + 1))
    failed+=("$t")
  fi
  rm -f "$log"
done

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ]

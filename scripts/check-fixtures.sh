#!/usr/bin/env bash
# Plans under fixtures/plan must pass conftest, except bad-*.json which must fail.
set -uo pipefail
cd "$(dirname "$0")/.."

rc=0
for f in fixtures/plan/*.json; do
  case "$(basename "$f")" in
    bad-*)
      if conftest test --all-namespaces -p policy "$f" >/dev/null; then
        echo "FAIL $f: expected violations, got none"
        rc=1
      else
        echo "ok   $f (violations as expected)"
      fi
      ;;
    *)
      if conftest test --all-namespaces -p policy "$f"; then
        echo "ok   $f"
      else
        rc=1
      fi
      ;;
  esac
done
exit $rc

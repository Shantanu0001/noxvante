#!/bin/sh
set -eu
unset PYTHONHOME PYTHONPATH PYTHONSTARTUP PYTHONINSPECT PYTHONUSERBASE
export PYTHONDONTWRITEBYTECODE=1
umask 077
cd "$(dirname "$0")/.."
py=${PYTHON:-python3}
if [ "$#" -eq 1 ] && [ "$1" = "--source" ]; then
  "$py" -I -S build.py
  "$py" -I -S ci/preflight.py --source
elif [ "$#" -eq 0 ]; then
  "$py" -I -S ci/preflight.py
  "$py" -I -S build.py
else
  echo "Usage: sh ci/verify.sh [--source]" >&2
  exit 2
fi
"$py" -I -S ci/inventory.py --check
"$py" -S -m unittest -v
"$py" -S check_live.py
"$py" -S replay.py
"$py" -S crosscheck.py
"$py" -I -S dist/noxvante.pyz detect examples/dns.jsonl --summary-only --strict
"$py" -S ci/check_release.py
"$py" -S ci/scan.py

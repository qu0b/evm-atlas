#!/usr/bin/env bash
# Compiler-idiom catalog & dataset manifest validator gate. Self-activates when corpus/tools lands.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if [ ! -f corpus/tools/validate.py ]; then
  echo "::notice title=corpus::catalog validator not present yet; gate inactive."
  exit 0
fi

python3 corpus/tools/validate.py
python3 corpus/tools/test_validate.py

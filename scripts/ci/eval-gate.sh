#!/usr/bin/env bash
# Offline golden-corpus ABI evaluation gate.
# Contract: exit 0 = no regression, exit 1 = regression or corpus/baseline error.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if [ ! -f corpus/golden/manifest.toml ]; then
  echo "::notice title=eval-gate::no offline golden corpus yet; gate inactive."
  exit 0
fi

# Unit tests cover ABI canonicalization/hashing, legacy mutability, nested tuples, scoring
# formulas, and baseline regression detection without touching the current corpus thresholds.
cargo test --locked -p evm-eval --lib

# Run the standalone scorer offline against the checked-in corpus and thresholds.
cargo run --release --locked -p evm-eval -- \
  --corpus corpus/golden \
  --baseline corpus/golden/baseline.json

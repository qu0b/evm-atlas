#!/usr/bin/env bash
# Offline golden-corpus evaluation gate (Issue 1 hook). Self-activates when corpus/golden lands.
# Contract: exit 0 = no regression, exit 1 = regression.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if [ ! -f corpus/golden/manifest.toml ]; then
  echo "::notice title=eval-gate::no offline golden corpus yet; gate inactive."
  exit 0
fi

out="${RUNNER_TEMP:-$(mktemp -d)}/eval.ndjson"
cargo run --release --locked -p evm-atlas-cli -- eval \
  --corpus corpus/golden \
  --baseline corpus/golden/baseline.json \
  --format ndjson > "$out"

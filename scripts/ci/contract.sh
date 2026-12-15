#!/usr/bin/env bash
# Rust <-> Python contract gate. Self-activates in two stages as Wave-1/Wave-2 artifacts land.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if [ ! -f schemas/cli-v1.schema.json ]; then
  echo "::notice title=contract::CLI contract v1 not introduced yet; skipping handshake."
  exit 0
fi

"${EVM_ATLAS_BIN:?set EVM_ATLAS_BIN}" version --format ndjson | head -n1 | grep -q '"contract":"evm-atlas.cli"'

if [ ! -f py/tests/test_engine_contract.py ]; then
  echo "::notice title=contract::Python e2e contract tests not present yet; handshake passed."
  exit 0
fi

cd py && uv run --frozen pytest -q -m contract

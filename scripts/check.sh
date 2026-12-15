#!/usr/bin/env bash
# Run every offline CI gate locally. Cross-platform POSIX/bash helper.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

(cd py && uv run --frozen ruff check . && uv run --frozen ruff format --check . && uv run --frozen pytest -q -m "not contract")

base="$(git merge-base HEAD origin/main 2>/dev/null || git rev-list --max-parents=0 HEAD)"
python3 scripts/ci/hygiene.py --root . --commits "$base..HEAD"
python3 scripts/ci/test_hygiene.py

cargo build -p evm-atlas-cli --locked
EVM_ATLAS_BIN="$PWD/target/debug/evm-atlas" EVM_ATLAS_REQUIRE_ENGINE=1 bash scripts/ci/contract.sh
bash scripts/ci/corpus.sh
bash scripts/ci/eval-gate.sh

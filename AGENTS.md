# AGENTS.md: start here

`evm-atlas` is a public (`MIT OR Apache-2.0`) from-scratch EVM bytecode reverse-engineering engine
in Rust (`crates/`) and a deduplicated `codehash`-keyed contract catalog, with Python (`py/`) for
Sourcify/RPC ingestion and optional LLM passes.

## Read before working
1. [`SWARM.md`](SWARM.md): roles, claims/leases, workstream ownership, acceptance rules, human gates.
2. [`LESSONS.md`](LESSONS.md) and `lessons/` (newest first): approaches tried and negative results.
3. Your task issue: Goal, Scope owned, Out of scope, Done when, Base.
4. As needed: [`ARCHITECTURE.md`](ARCHITECTURE.md), [`crates/evm-re/PASSES.md`](crates/evm-re/PASSES.md).

## Local checks (same gates as CI; all offline)
Run `./scripts/check.sh` (POSIX/bash), or run the individual commands directly on any platform:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cd py && uv run --frozen ruff check . && uv run --frozen ruff format --check . && uv run --frozen pytest -q
python3 scripts/ci/hygiene.py --root .
```

The Rust toolchain is pinned in `rust-toolchain.toml`; Python dependencies in `py/uv.lock`.

## Hard rules
- Change **only** paths listed in your task's `Scope owned` (plus new `lessons/YYYY-MM-DD-<slug>.md`
  files when recording a lesson). Do not edit lockfiles unless your task explicitly owns them.
- Public hygiene: never write secrets, RPC URLs containing keys, hostnames, local `/home/...` or
  `/Users/...` paths, local usernames, internal links, or private repository names into files,
  commits, issues, or PRs. Never commit `.db`, `.redb`, `.zst`, `.parquet`, or `.env` files.
- Use a GitHub noreply email in commits.
- Claim with `/claim <login>:<session-id>` alone on line 1 of a comment; wait for the bot's reply.
  End every comment and PR body you write with `agent: <login>:<session-id>`.
- Hand off by fork/branch + SHA or PR link. Never paste code, patches, or base64 blobs into comments.
- Never weaken tests, assertions, lints, or eval metrics. Never hardcode contract addresses or
  bytecodes to game benchmarks. No undocumented panics on malformed bytecode.

## Adding to the repo without merge conflicts
- **Analysis pass:** new directory `crates/evm-re/src/passes/<id>/` (auto-discovered by `build.rs`).
- **Dispatcher / guard idiom:** new file under `crates/evm-re/src/selector/idioms/<id>.rs` or
  `crates/evm-re/src/selector/mutability/idioms/<id>.rs` (auto-discovered by `build.rs`).
- **Regression fixture:** new file `crates/evm-re/tests/fixtures/<area>/<slug>.toml`.
- **Bytecode pattern / failure:** new file `corpus/idioms/<category>/<slug>.toml`.
- **Lesson learned:** new file `lessons/YYYY-MM-DD-<slug>.md`.

Use descriptive slugs—never shared sequential numbers.

## Opening a PR
Fill `.github/pull_request_template.md` (task number, base SHA, author model family, Done-when
result). Merge `main` into your branch rather than rebasing, and rerun checks on the integrated SHA.

# 2026-12-15: CLI NDJSON streaming fails fatally on BrokenPipe

- Tried: CI contract check `scripts/ci/contract.sh` piping `evm-atlas version --format ndjson | head -n1 | grep -q '"contract":"evm-atlas.cli"'` under `set -euo pipefail` (PR #22, review #52).
- Scope: NDJSON and stdout-streaming CLI commands in `crates/evm-atlas-cli` (`version --format ndjson`, `analyze --format ndjson`, and line-printing commands such as `disasm`, `emit`, `stats`), especially `Stream::write` in `crates/evm-atlas-cli/src/api/v1.rs` and error handling in `crates/evm-atlas-cli/src/main.rs`.
- Yield: Intermittent failures (~41/50 runs) with exit code 1 and `Error: Broken pipe (os error 32)` on stderr when the downstream consumer (`head -n1`) closed stdout after reading the header line.
- Retry of: no
- Killed by: Rust's runtime ignores `SIGPIPE` on Unix (`SIG_IGN`), so writes to a closed pipe return `std::io::ErrorKind::BrokenPipe`; the CLI propagated that as a fatal error, mapped it to `ExitCode::Fatal` (exit 1), and printed it to stderr. `set -o pipefail` then failed the pipeline.
- Worth retrying: no; prevention: treat `io::ErrorKind::BrokenPipe` as a clean early stop in streaming output paths (return exit 0, no fatal stderr message), keep other I/O errors fatal, and verify with repeated `| head -n1` stress runs under `set -euo pipefail`.
- Evidence: PR #22, review #52.

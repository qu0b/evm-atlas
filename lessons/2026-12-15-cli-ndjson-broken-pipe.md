# 2026-12-15: CLI NDJSON streaming fails fatally on BrokenPipe

- Tried: CI contract check piping NDJSON CLI output into `| head -n1 | grep -q ...` under `set -euo pipefail` (PR #22, review #52).
- Scope: streaming CLI commands (`version`, `analyze`, `disasm`, `emit`, `stats`) in `crates/evm-atlas-cli`.
- Yield: Intermittent failures (~41/50 runs) with exit code 1 and `Broken pipe (os error 32)` when the downstream consumer closed stdout after reading the header line.
- Retry of: no
- Killed by: Rust resets SIGPIPE to `SIG_IGN`, so writes to a closed pipe return `io::ErrorKind::BrokenPipe`; the CLI propagated that as a fatal error (exit 1) and printed it to stderr.
- Worth retrying: no; prevention: catch `io::ErrorKind::BrokenPipe` in streaming commands and exit cleanly (exit 0) without a fatal stderr message, verified with repeated `| head -n1` stress runs.
- Evidence: PR #22, review #52.

# 2026-12-26: Other systems need a run, not only a build

- Tried: running the tests of the store and the CLI as Windows programs. `AGENTS.md` says that the
  checks run "on any platform", but CI only has Linux.
- Scope: `crates/evm-store`, `crates/evm-atlas-cli`; Windows (x86_64, GNU) under Wine. macOS (arm64)
  was only type-checked.
- Yield:
  - Every command that writes a segment, a bundle, a manifest, or a report failed on Windows with
    "Access denied": exports, `promote`, and `progress rollup`. Before a file gets its final name it is
    flushed to the disk, and the handle for that was opened for reading. Linux does not care, Windows
    only flushes a file that is open for writing. 37 tests failed for this one reason, and the program had
    compiled without a warning.
  - `--vyper` takes a directory "as kept by vvm", but `vvm` calls its files `vyper-<version>.exe` on
    Windows, so none was found. `solc-select` adds no suffix. Both work now.
  - Clippy failed on Windows, because some imports are only used by tests that run on Unix.
  - Two tests assumed Linux: one compared paths as text, one unlocked a file that it had not locked.
- After that, the same six bundles were promoted on both systems with the official solc 0.8.28 and
  Vyper 0.3.10 for each. All files that `export-indexed`, `promote`, and `progress rollup` wrote are
  the same bytes, and so is the text of all commands except for `\` in paths.
- How to check a build without a cross compiler: `cargo clippy --target <target>` never links, so the C
  compiler for SQLite and zstd (`CC_<target>`, `AR_<target>`) can be a script that writes empty files.
  To run the tests, use `gcc-mingw-w64` and `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine`.
- Wine is not Windows. `File::unlock` always fails there: it unlocks twice, and Wine answers the second
  time with another error than Rust expects. Reproduce such a failure in ten lines before changing code
  for it.
- Killed by: n/a
- Worth retrying: yes, after changes to locks, renames, or how compilers are started.
- Not covered: the tests with stand-in compilers are scripts and only run on Unix. Windows has no limits
  for the memory and the CPU time of a compiler, only the one on the clock. Nothing was run on real
  Windows or macOS.
- Evidence: PR #347

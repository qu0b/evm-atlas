# 2026-12-29: where `usize` has 32 bits, the engine did not compile, and numbers that were cut off hid code

- Tried: building `evm-re` for wasm32 and i686, and comparing its output with that of the 64-bit build. re-core
- Scope: report, skeleton, and parameter types of 371 real codes (165 of the dev set, 206 random ones of mainnet), with
  overflow checks; the walk in `lib.rs` that tells code from data; all open engine PRs merged
- Yield: four places, see below. The output for 370 of the 371 codes was the same, the other one was a panic
- Retry of: no
- Killed by: -
- Worth retrying: the comparison, after larger changes of the engine. No CI job builds for 32 bits
- Evidence: two tests in `appended_data.rs`, run on i686 without and with the repair

| Where | What went wrong with 32 bits |
|---|---|
| `ir/params.rs` | a literal of 10,000,000,000 for a `usize`, so nothing compiled |
| `ir/params.rs` | `last + 1` for the largest `uint32` overflows (one of the 371 codes) |
| `lib.rs`, constants | 2**32 was a known zero: a branch on it was never taken, and the code behind it was data |
| `lib.rs`, tables | a mask of 2**32 left one value of an index instead of two, so an entry was not looked at |

- **`fold(0, |n, &byte| n << 8 | usize::from(byte))` drops what does not fit, without a panic,** even with overflow
  checks. `usize::try_from` does not. Where only the low bits are kept on purpose, a second value has to say whether they are
  all.
- **A cut-off number matters only where it rules something out.** The target of a jump is cut off as well, but there the
  walk only gets to a block more. My first test expected otherwise and still failed with the repair, so a new test
  has to run with the repair, too, before its reason is written down.
- **How to run it without root:** the standard library of `i686-unknown-linux-musl` in a toolchain directory of its own,
  and `rust-lld` as linker. The programs are static and need no 32-bit system. `cargo check -p evm-re --target
  wasm32-unknown-unknown` is enough to notice the first row.

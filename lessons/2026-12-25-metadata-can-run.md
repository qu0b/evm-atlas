# 2026-12-25: recognize metadata by its form alone

- Tried: strip everything at the end of the bytecode that parses as compiler metadata, and analyze
  the rest.
- Scope: `split_executable` in `evm-re`; 9,557 contracts (dev, active, generated, random deployments,
  blind sets by count only).
- Yield: code can hide there. A jump into the digest runs it, and the report said nothing about its
  `SSTORE` and `SELFDESTRUCT`.
- Retry of: no
- Killed by: a stricter format does not help, because the 32 bytes of a digest can be anything. What
  counts is whether execution gets there.
- Worth retrying: no. Two versions of the new rule were wrong as well, because a constant is not
  always a jump target. The free memory pointer `0x40` equaled the address of a `0x5b` byte in the
  digest of a small contract. And solc puts long constants behind the code: with a constant that
  starts with `0x5b`, the address that `CODECOPY` loads it from looked like a way into the metadata.
  Dev and 208,860 random digests in real contracts did not show the second mistake. One more false
  `delegatecall` in the totals of the blind holdout did, and planting a `0x5b` at the copied
  addresses of dev contracts then reproduced it (393 of 9,409, now 0).
- Evidence: `crates/evm-re/tests/runnable_metadata.rs`, PR #348

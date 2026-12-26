# 2026-12-25: limits on the compiler do not cover what is done with its output

- Tried: promoting bundles whose sources are valid but compile to very large code (store-cli).
- Scope: `crates/evm-store/src/verify.rs`, `dataset promote` with solc 0.8.28.
- Yield: the compiler has limits for time, memory and output, but the comparison runs in the promoter itself. If the code does not match, its selectors are recovered, and that takes about 550 bytes of memory for each byte of code in the worst case. A function that returns a string of 12 million `[` compiles without a warning that stops it, and `[` is `0x5b`, a `JUMPDEST`. That one bundle took 6.5 GB, in every run, and was accepted as T3 because its only selector is right. Compiled code of more than 128 KiB is now refused, unless the target is as large. The same bundle takes 249 MB.
- Retry of: no
- Killed by: -
- Worth retrying: no. Raise the limit if chains with larger contracts are added. The largest contract of 1,434 in the off-git dev catalog has 24,560 bytes.
- Evidence: branch `work/store-cli-vyper-verify`; test `only_code_of_a_plausible_size_is_analyzed`.

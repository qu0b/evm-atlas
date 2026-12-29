# 2026-12-29: code without a source is often known already

- Tried: before writing a source for a contract, look which contracts with a source have the same functions.
  A function gets a digest of the instructions that a walk from its entry meets, with the place of each block
  replaced by the order in which the walk finds it, and a second digest without the numbers.
- Scope: 1,257 random mainnet contracts without a source (no clones, no gas tokens, no contract of a blind
  catalog) against 7,188 that have one.
- Yield: 18 % have at least 90 % of the code of their functions, but for numbers, in ONE contract with a source,
  29 % at least half, 41 % at least a quarter. The share grows with the catalog: of 677 of these contracts, 9, 12,
  and 14 % had 99 % or more with 1,626, 3,252, and 6,504 contracts to compare with.
  Then the real task: 67 contracts with five or more functions, 11 of them at least 90 % known. The public source
  that `similar` names, unchanged: two are T1 at once, two have two or three numbers to change, one has
  the same blocks in another order. For the other six the license of the source does not allow it.
- Retry of: no. `2026-12-29-the-first-source-from-bytecode.md` took three drafts, because nobody had asked.
- Killed by: -. Refuted on the way: to preselect by selectors, which the catalog has an index for. The 100
  contracts that share the most of them contain 343 of 519 matches. Functions have other names, and popular
  names say nothing. All contracts can be read instead: 6,195 take 6 s of CPU time.
- Worth retrying: yes, with all contracts on Sourcify in place of a sample. What was found here is a lower
  limit.
- Two tests of the tests: the first run of planted mistakes printed nothing for any of them, nor for the control,
  so it had not run. And two of 16 went unnoticed then: no test had two functions with the same blocks in which a jump
  goes to the other one of two blocks that are both known.
- Evidence: `crates/evm-store/src/similar.rs`, `evm-atlas similar`, branch `work/store-cli-similar`.

# 2026-12-25: Vyper shows a type where a value enters, not where it leaves

- Tried: return types of Vyper functions (re-emit stream, no issue). Vyper returns words without
  cleaning them, so the rules for solc say nothing, and 177 of 1,431 dev contracts had no return type.
- Scope: `crates/evm-re/src/emit/vyper.rs`; dev and blind holdout catalogs, 128 generated contracts,
  11 releases from 0.2.4 to 0.4.3.
- Yield, Vyper only, precision / recall: dev .9995 / .717, blind holdout .998 / .764, fresh blind draw
  1.000 / .729. All compilers, blind holdout: .994 / .737 -> .995 / .872.
- Why it works: every value has one static type. A narrow one is checked where it enters (an argument,
  or since 0.3.0 the result of a call), so an argument without a check is a full word. Making a value
  wider takes no code and making it narrower always does, so a variable has the widest type of what is
  written to it.
- What cost the most until it was found:
  - Internal functions before 0.3.0 get their return address as `PC + 6`, keep it in memory, and restore
    saved variables in a loop. States have to be told apart by return addresses in memory as well.
  - One path that is understood is enough, because all of them return the same types. Giving up because
    another path was unclear, or because the work limit was reached, lost a tenth of all functions.
  - Blocks that only revert need no state. Skipping them made this four times faster.
- What looks like evidence and is not:
  - Elements of an array that a call returns are not checked, also in new releases.
  - `x < 0` followed by a revert is a conversion from `int128` to `uint256`. Only that copy changes its
    type, not the variable.
  - `bool`, `address`, and `uint8` become `uint256` without any code. Generated contracts do that a lot
    (precision .87 there), real ones hardly ever.
- Not claimed: constants, and variables that only the constructor writes. Most of what is missing.
- Found by tests: working out types by recursion is exponential if variables depend on each other in a
  circle. All types start as nothing and only get wider, so a worklist ends in linear time.
- Retry of: 2026-12-25-the-encoder-knows-the-return-type.md, which dropped "any claim about Vyper"
- Killed by: -
- Worth retrying: arrays of dynamic size, and types of Vyper storage in the skeleton
- Evidence: `work/re-emit-vyper-returns`, `crates/evm-re/tests/vyper_returns.rs`

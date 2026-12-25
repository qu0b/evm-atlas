# 2026-12-25: Checking static claims by executing the bytecode

- Tried: Comparing RC-CFA with a small independent interpreter instead of only with ABIs. One test
  steps the abstract state next to the concrete machine and compares every known word; the other runs
  whole contracts and looks for blocks, jumps, guards, effects, and topics the analysis denied.
- Scope: `crates/evm-re/src/cfa/**`; 610 verified mainnet contracts (dev set), 1,000 inputs each,
  and generated programs.
- Yield: Seven defects that ABI scores had not shown, or not explained:
  1. An exploration cut off by its state budget looked complete, so `transfer` was a `view` function.
  2. `SWAP` below the known stack left the wrong operand on top.
  3. Constants that solc keeps behind the code (`CODECOPY`, then `MLOAD`) were unknown.
  4. Nested calls of one helper shared a context, which lost the outer return address.
  5. Events that share one `LOG` were joined, and the fourth topic was lost.
  6. `2 ** n`, with which solc before 0.5 builds masks and selectors, was not folded.
  7. The first version of the fix for 1 missed two forms of code addresses: solc function pointers,
     and the `n + PC` of early Vyper.
  Extending it to custom errors and storage found three more:
  8. An error selector that shares a word with the selector of a call was rejected.
  9. `mapping(string => ..)` and `mapping(bytes => ..)` were unknown: the hash has no constant length.
     solc stores the slot last, right behind the key, whatever the version. The exception is a zero,
     which also terminates a copied string.
  10. A key that solc keeps behind the code was not tried on hashes that solc computed in advance.
- Retry of: no
- Killed by: -
- Worth retrying: no for these variants:
  - comparing only what is reachable and which effects occur: it missed 7 of 10 deliberate bugs in the
    engine. Comparing the values themselves catches those 7;
  - exploring unseen blocks first when the budget is short: 44 of 5,163 functions were still cut off
    instead of 47, because the call tree is what grows;
  - ignoring contexts also when a jump target is unknown, not just when the budget ends: it turned 8
    correct `view` labels into `nonpayable` and found no writer.
  An execution can only refute a claim. The oracle says nothing about code its inputs do not reach (a
  third of the blocks), nor about results that are merely imprecise.
- Still open: `SLOAD(base + index)` of a fixed-size array. 38 dev contracts still access slots that are
  not reported, 19 of them Vyper. The two solc ones that were traced are arrays; the rest is not
  classified, and includes getters that read any slot. `unknown + constant` alone is no proof, because
  `storage pointer + member` looks the same once the pointer is unknown.
- Watch out: a rule that changed nothing on 610 dev contracts was removed as useless, and four golden
  fixtures lost two errors each. Equal totals on one set do not show that a rule is dead.
- Evidence: `crates/evm-re/src/cfa/lockstep.rs`, `crates/evm-re/tests/execution_oracle.rs`.

# 2026-12-26: `mload(0x40)` is only a pointer if the contract has a heap

- Tried: The trace of custom errors assumed for every contract that `mload(0x40)` is at least `0x80`, so that a
  write through it leaves scratch memory alone. Vyper has variables there, and in hand-written code the word is
  zero until something is stored. Now the contract has to store a constant from `0x60` to `0xffff` at `0x40`.
- Scope: `crates/evm-re/src/ir/errors.rs`, `cfa/{step,reachability}.rs`; 7,792 mainnet contracts, 26,106 errors.
- Yield: No report changes on mainnet. `mstore(0, error); mstore(mload(0x40), x); revert(0, 4)` without a heap
  was reported as the error, although the write replaces it.
- Retry of: 2026-12-26-assumptions-may-only-add.md
- Killed by: -
- What the assumption is worth: without it, 4,079 of 13,024 errors on dev are lost. So it has to stay for
  contracts that have a heap.
- Does not work: taking a smaller constant at `0x40` as evidence against a heap. 24 errors in 6 dev contracts
  are lost, because hand-written code in Solidity borrows the slot for arguments and puts the pointer back.
- The random test knew about the gap: it left out runs in which the pointer was destroyed. A test that excuses
  some runs shows which assumption nobody checks. Programs without a heap excuse none now.
- Four older tests loaded `0x40` without storing a pointer. One expected that `mstore(0, 0)` keeps an error at
  `mload(0x40)`, which is address 0 there. They have solc's prologue now, and their assertions are the same.
- What it costs: code that never stores a pointer and still builds an error at `mload(0x40)` returns that error
  from address 0, and is not reported anymore. No contract in the mainnet sets does this.
- Left: a contract with a heap that stores something small at `0x40` and uses it as an address.
- Worth retrying: no.
- Evidence: `crates/evm-re/tests/revert_errors.rs`, `crates/evm-re/tests/error_execution.rs`.

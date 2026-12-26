# 2026-12-26: An assumption about the compiler may add findings, but not decide what runs

- Tried: Exploring a contract twice if solc's via-IR seems to keep variables in front of the heap: once for
  any code, and once with the assumption that no computed address reaches them. The first exploration alone
  decides which code runs, and the second one only adds findings.
- Scope: `crates/evm-re/src/cfa/{reachability,step}.rs`, `ir/errors.rs`; 7,792 mainnet contracts, 43 of which
  change in the number of states.
- Yield: No finding changes on mainnet. Code that only begins like solc's can no longer hide storage, jumps, or
  blocks: `mstore(calldatasize(), 7)` does reach `0x80`.
- Retry of: 2026-12-26-memory-in-front-of-the-heap.md
- Killed by: -
- What works:
  - Keeping both explorations apart. Marking words as "assumed" in one exploration is not enough: an assumed
    word may be the address of the next write, the length of a copy, or the target of a jump.
  - No second exploration if the first one used up its budget. No report changes, and the worst case for hostile
    code stays the same. Contracts with such variables take 1.35x the CPU time, and they are 1 of 200.
- Does not work: random programs with random call data. The first version of the test passed on the engine with
  the fault, because hardly any call wrote to the right address. It needs call data that is full of such addresses,
  and a look at the word right behind the write.
- An older test had the assumption as its expectation: that the write above cannot change a branch on `0x80`. It
  asks for the opposite now, and a second test asks for the finding that the assumption is there for.
- Worth retrying: no.
- Evidence: `crates/evm-re/tests/private_memory.rs`, `crates/evm-re/tests/execution_oracle.rs`.

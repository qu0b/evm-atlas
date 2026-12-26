# 2026-12-26: Where the heap of old compilers starts, and which proof comes next

- Tried: Finding out why the lifter cannot show that a stored value is a pointer to free memory.
- Scope: `crates/evm-re/src/ir/ssa/**`; 476 open mainnet contracts, 244 blind ones as totals.
- Yield: The bytes of 90.0% of the events of lifted functions are known instead of 86.9%, and 68.7% instead of
  67.0% of those of calls. Blind events 93.8% instead of 92.6%. No function differs from the bytecode.
- Retry of: -
- Killed by: -
- What works: The contract says itself where its heap starts. Before 0.4.22, solc had no word of zeros behind
  the pointer and stored 0x60, not 0x80. The proof asked for at least 0x80 and trusted no pointer of these
  contracts. It only needs addresses behind the pointer's own word. Rounding down is another matter: 0x80 stays
  in the heap with multiples of up to 0x80, and 0x60 only with multiples of up to 0x20.
- Does not work, by the count: showing pointers with the overflow check that solc puts behind an allocation
  (`new > 2^64 - 1 || new < old`). Of 7,189 stores without a proof, 17% have it and 80% have no check at all.
- Worth retrying: yes. Lengths from memory or storage are the largest group left. A copy of that many bytes had
  enough gas, so the length is small behind it.
- Evidence: `crates/evm-re/tests/memory_contents.rs`, `crates/evm-re/tests/execution_oracle.rs`.

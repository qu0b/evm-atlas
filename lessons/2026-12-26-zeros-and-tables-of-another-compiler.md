# Zeros and jump tables of another compiler

**Symptom.** Before Shanghai, Solar writes every zero in front of the first call as `RETURNDATASIZE`. The analysis
took it for an unknown number, so slot 0, mappings hashed at address 0, and errors built there were lost: mapping
recall .70 on generated Solar contracts, with every score on contracts of solc and Vyper unchanged.

**What holds.** `RETURNDATASIZE` is 0 on a path without a call or creation (EIP-211). That is one bit per state: true
at PC 0, false behind any of the six opcodes and where such a path joins, and unknown (so false) wherever code is
entered without a known way to it.

**What that alone did not solve.** A third of the mappings stayed lost, because nothing knew the way to the function:
Solar jumps to `base + stride * (selector & mask)`, `base + stride * (selector % n)`, or `byte(i, table)`. A mask, a
remainder, and a byte of a known word are bounded, so the state goes on in each `JUMPDEST` within the bounds.

**Limits, each with a test.**
- The jump still counts as unresolved. The bound of a number may rest on the assumed length of an array, and code
  must not be able to hide behind such an assumption.
- Constants that were joined are a range as well, but do not lead to what lies between them.
- At most 4,096 bytes, and each entry costs budget.

**Side effect.** `x % n` is an index now, so an array accessed as `ring[i % 4]` is found in code of solc and Vyper too.

**For the next one.**
- Compile a probe with every optimizer setting. The table in a word only appeared with 1,000,000 runs, after the
  first two shapes already looked complete.
- A mainnet sample that has few contracts of a compiler says nothing about it: 6,188 contracts, no fact changed.
- An older test demanded that `pc & CALLDATASIZE` does not lead to `pc`. With `pc` bytes of call data it does.

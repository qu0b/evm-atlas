# 2026-12-26: Replace the start of the code to find what an analysis loses on the way

- Tried: trace the storage differences that nobody had read among 1,341 dev contracts with completed layouts.
- Scope: nine dev contracts, and small programs in Solidity with controls.
- Yield: two real gaps of the merged engine. The other differences are the engine's credit or no fault:
  - Slots that assembly picks (`sload(0x52)`, `sstore(7, 5)`) are real, no layout lists them.
  - Variables behind a condition that is always false, once because all five callers pass `false`, are never read. A
    variable whose slot is only compared, `eq(address(), self.slot)`, is not either.
  - **A list of known memory words that is full drops the slot of a mapping.** Large structs that are set to zero fill
    it. 126 words are fine and 127 are not. The author of the engine change found the same at the same time.
  - **An index that is a constant on some paths is no index any more once many paths are joined.** 12 of 12 builds of
    a small contract lose their array, and none if the index is always computed.
- How: a block is analyzed alone if the first bytes of the code are replaced by pushes and a jump to it.

      PUSH1 .. CALLDATALOAD (once per stack item)  PUSH2 <block>  JUMP

  The slots were found from every block, also from the first one of the function. So the loss was in what the real
  start does and the replacement did not: `mstore(0x40, 0x80)`. With it in front, the slot was gone again. That took
  two minutes, and reading the walk would have taken much longer.
- Mistakes on the way:
  - The first programs for the full memory passed, because a member that gets an unknown value makes room again.
  - The first explanation of the lost index was half right. A patch for the join changed nothing in 143 programs, as the
    index arrives by a jump backwards, where the engine gives up ranges on purpose. It was dropped.
  - `behavior-eval` reported "0 wrong" for an engine that wrote no bodies. It refuses to do that now.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for every miss whose block looks simple.
- Evidence: `corpus/idioms/storage/keys-hashed-after-large-structs.toml` and
  `corpus/idioms/storage/index-that-is-a-constant-on-some-paths.toml`

# 2026-12-25: every access to a slot tells the type of its variable

- Tried: reading the types of storage variables from bytecode, where skeletons declared every variable as
  `uint256` and every mapping as `mapping(uint256 => uint256)` (re-emit stream, no issue). The code is run
  from PC 0 with unknown calldata. Each word is described byte by byte: a known literal, or byte `n` of a
  source such as a slot.
- Scope: 909 dev, 959 blind holdout, and 375 generated contracts; two fixtures with 12 builds each from
  solc 0.4.26 to 0.8.28.
- Yield: see the pull request for the scores.
- What made it reliable:
  - **Bytes instead of masks.** solc moves and cuts variables with `AND`, `DIV`, `SHR`, `MUL`, and
    `SHL`, in any order. On a list of bytes, all of these are the same few moves, and what is left of a slot
    when it is used is one variable.
  - **Writes outweigh reads.** `uint8(number)` reads a part of a word like a variable, but a variable that
    shares its slot is written with the rest of the slot kept. A write of the whole word settles it.
  - **Checked arguments.** Since 0.8, the ABI decoder compares an argument with its cleaned value and then
    uses it uncleaned, so the key itself shows no type. The comparison has to be followed.
  - **The widest key wins.** solc cleans every key to the declared type, so a narrower one is only a value
    that is known to be small.
  - **Contexts by return address.** Internal functions such as `_transfer` get slots as arguments. Merging
    their callers gives one slot the type of another. The innermost five return addresses keep them apart.
- Dropped on the way:
  - A key that is any shifted value as `uint256`. It is right for `i / 256` in a bitmap, and wrong for an
    address taken from the highest bytes of packed data. Only the shift by one byte stays.
  - A type for the slots of Vyper, which stores all values as whole words.
  - Tests that expect the slots that the analysis finds. Another branch improves that, so the tests give the
    declared slots to the emitter and compare only the types.
- Retry of: no
- Killed by: -
- Worth retrying: arrays of fixed size. Their elements look like single variables, and only an access with
  an unknown index and its bounds check shows the length.
- Evidence: `work/re-emit-storage-types`, `crates/evm-re/tests/storage_types.rs`

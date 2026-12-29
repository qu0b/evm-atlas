# 2026-12-28: try each value of an index instead of recognizing the shape of a table

- Tried: telling the selector tables of Vyper's `--optimize codesize` (0.3.10, 0.4.x) from code. The walk that finds what can run knew one table with a jump right
  behind it. Here, an entry of 5 bytes says where a second table is and how many entries that has, and the jump comes two blocks later
- Scope: `Tables` in `crates/evm-re/src/lib.rs`
- Yield: 8 of 5,153 verified dev contracts have fewer blocks that count as code (Vyper 0.3.10 and 0.4.3), none of 4,500 random mainnet codes, and 6 of 5,403 blind ones.
  None has more, and the walk costs the same
- Retry of: no
- Killed by: -
- Worth retrying: yes, for other values that code computes from a bounded index, such as the slots of a packed array
- Evidence: `crates/evm-re/tests/jump_tables.rs`
- **One small interpreter replaced three readers of patterns.** It runs a block once for each value that `x % n` or `x & n` can have. The first table of Vyper, the second one,
  and both of Solar are the same thing for it, and so are the entries of 7 and 8 bytes and the forms of Venom, which compute the address in the first block and jump in the third.
- **Know how many bits are known, not whether a word is known.** A load of 7 bytes leaves 25 bytes of older memory in the word. `(entry >> 8) & 65535` is known all the same,
  and the whole word is not. With "known" or "unknown", one of the two is wrong.
- **An index has to be read together with the entry that bounds it.** Address and size of the second table come from the same entry of the first. Taken apart, every address goes with
  every size, and the last table seems to go on into the data behind it.
- **Pay for the values before you make them.** A choice of n values costs n runs, and choices multiply. The budget is counted in instructions that run, and a block with too many
  is left out as a whole: then everything counts as code, as before.
- **Stop at the first target that is not known.** If the tables are cut off, an entry can have any value, and so the first version tried them all until its budget was gone: 0.27 s in a
  debug build for 200 bytes. No result showed that, because giving up is right there. Only a test that cuts off programs at every byte did: 80 s instead of 6, and it has no limit.
- **Whoever replaces a reader has to run the tests of the old one, not only new ones.** The first version could not read Solar's tables in a word: the folding of constants that it
  uses has no `BYTE`. What is not known is silent here, because then everything counts as code. The comparison of 15,056 real contracts showed nothing, two old tests did.
- Pitfall: `runnable_cfg` only knows the instructions. If the code ends with a table whose last byte is read as the operand of a `PUSH`, the last entry is missing there and the
  walk gives up. My comparison used it and showed no gain for half of the contracts. The engine reads the bytes.

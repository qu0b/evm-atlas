# 2026-12-26: enums and lengths, told by how the code halts

- Tried: random contracts with random parameter lists, compiled by solc 0.4.11 to 0.8.39, against their ABIs,
  to find wrong parameter types (re-flow stream)
- Scope: `ir/params.rs`; a list counts as right only if all of its types are
- Yield: wrong lists 16 to 0 of 613 on random contracts that no rule was written for, 89 to 71 of 12,901 on dev, and
  92 to 77 of 13,297 on the blind holdout. Right lists: 572 to 613, 12,729 to 12,830, and 13,153 to 13,220
- What was wrong, all of it in rules that real contracts had confirmed for a day:
  - **`x < 3` alone says nothing.** An enum, an index, and `require(x < 3)` start alike. What tells them apart is
    how the code halts for other numbers: `Panic(0x21)` or `INVALID` for an enum, `Panic(0x32)` for an index, an
    empty `REVERT` for the decoder. A `uint256` is one that no decoder rejects.
  - **`a - b` in front of a `JUMPI` is `a != b`.** The optimizer of solc writes it that way. It was taken for
    arithmetic, which enums do not have.
  - **The first member of a struct lies where a list has its length.** Compared with a small number, it became the
    length limit that Vyper has for `Bytes[n]`, and the struct became `bytes`. The room that the decoder asks for
    tells a struct.
  - **`PUSH 0x40, PUSH 0x80, DUP2, MSTORE`** is how solc sets the free memory pointer with `--via-ir --optimize`.
    Without metadata such contracts were read with the rules for Vyper, and lost parameters.
  - **A check behind a use is one of the source.** In Vyper it is not: old versions use a value first.
- **Breadth first with a limit per block starves what comes later.** The twelve exits of one loop reached the
  next loop together, used up its twelve visits at its first instruction, and nothing behind it ran. Paths to code
  that has not run go first now. Neither depth first nor more steps is as good.
- **"Not known" and "seen" need two flags.** The first version marked values as rejected when a run was cut off.
  That was careful for one rule and evidence for another.
- Does not work, because the code does not show it: members of structs and arrays in the calldata that are never
  read, and `uint8(x)` with a `uint256` under ABI coder v1, which has the mask of a `uint8`
- Retry of: 2026-12-25-what-a-decoder-tells
- Killed by: -
- Worth retrying: `bool` with ABI coder v1, the most frequent `?` that is left there
- Evidence: `crates/evm-re/tests/parameter_types.rs`, `tests/fixtures/parameters/member_probe.sol`

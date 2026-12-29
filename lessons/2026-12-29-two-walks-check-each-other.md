# 2026-12-29: Two walks that share no code check each other

- Tried: Comparing the walk that tells code from data (`gets_to` in `crates/evm-re/src/lib.rs`) with the reachability of
  `cfa/`, block by block. Nothing is executed.
- Scope: 7,849 random mainnet contracts (7 of them twice) and 2,113 of dev, each with a `JUMPDEST` behind it that nothing
  names. Without one, nearly every contract names all of its `JUMPDEST`s, and the walk is skipped.
- Yield: 0 lost blocks. In 9,397 of the 9,962 both walks know where every jump goes. In 20 of them `cfa/` has blocks that the
  walk leaves out, and the walk is right: without its rule for branches (below), no block differs.
- Retry of: no
- Killed by: -
- Worth retrying: the other direction. In 780 of 3,000 contracts `cfa/` leaves out blocks that the walk keeps. Nobody has
  checked its reasons there one by one.
- Evidence: `crates/evm-re/tests/two_walks.rs`.

## Three differences that are no faults

- **A value is tested twice.** A token checks that the receiver is not zero, and its shared code asks again to find out
  whether tokens are burned. The walk remembers the first answer, `cfa/` does not, so only `cfa/` enters the code for
  burning. No call gets there.
- **`cfa/` ran out of states.** It then adds the rest without contexts, also what follows a call that never returns, such
  as solc's code for a panic. With 16 times as many states these blocks are gone.
- **A program takes values from an empty stack.** Execution fails there, and the walk stops. `cfa/` goes on with unknown
  values. Compilers do not write this, random programs do.

## What executions do not show

Calls of a contract check only the blocks that they get to, and most programs that test the walk are small. Of 13
mistakes planted into a copy of the walk, executions noticed nine and this comparison six. One was noticed by the
comparison alone: addresses from 0x1000 on are no addresses. No fixture of `evm-re` shows it without the block behind it.

So it does not replace executions. Three mistakes were noticed by neither: a difference with its operands swapped, `OR`
taken for `AND`, and an unknown word taken for true. Tests that call `analyze_bytecode` were not tried with them.

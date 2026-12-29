# 2026-12-29: one jump that nobody can follow makes every write unknown

- Tried: counting `unresolved_storage_writes` by compiler. 14 % of the dev reports admit writes to unknown slots, but
  35 % of those of Vyper, among them tokens with three mappings and nothing else.
- Scope: `cfa/`, for the reports of contracts from Vyper since 0.3.10
- Yield: Vyper's dispatcher takes the address of a function from a table in the code. That jump was unknown, so all code
  was entered with an unknown stack as well, and there `balances[x] -= n` finds its slot on the stack. The table is
  read now.
- Retry of: no
- Killed by: nothing, but no score had shown it. The slots were right, because the same code was also read on its own,
  and the note "may write to other slots" was true for an engine that did not know better.
- Worth retrying: the table of two levels that `--optimize codesize` writes is still unknown.
- **Count what the reports admit, and by compiler.** An honest "not known" in every third report of one compiler is a
  missing rule, not caution.
- Evidence: `crates/evm-re/tests/tables_of_jumps.rs`

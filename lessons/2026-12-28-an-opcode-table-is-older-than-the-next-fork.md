# 2026-12-28: an opcode table is always older than the next fork, so a report has to say where it ends

- Tried: a contract with `last = block.slotnum; emit Seen(last)`, compiled by solc 0.8.37, 0.8.39, and 0.9.0 for Amsterdam, legacy and via-IR.
  With the table up to Osaka, the function is `pure` in all six builds, and via-IR loses the event, too. Nothing in the report said why
- Scope: `crates/evm-re/src/passes/undefined_opcodes/`, `DiagnosticKind::UndefinedOpcode`
- Yield: such a report has a diagnostic now that names the opcode and its place. Of 5,153 verified dev contracts, 7 have one, of 4,500 random
  mainnet codes 2, and of 5,403 blind ones 8. In most of them, a call may run into data behind the code, and the note says that, too
- Retry of: no
- Killed by: -
- Worth retrying: yes, for the label. `pure` and `view` are claims about all that a function does, and behind an undefined opcode nobody knows
- Evidence: `crates/evm-re/tests/undefined_opcodes.rs`
- **Adding the opcodes of the next fork is no answer to this.** Compilers use them before the table has them, drafts change their numbers, and
  a catalog holds code for forks that the engine was not built for. The table can only say what it does not know.
- **An undefined opcode is not `INVALID` (0xfe).** Both fail today, but only 0xfe is reserved for failing.
- **A list of names in a stored report has to stay open.** `DiagnosticKind` was a closed enum, so an engine of the same version refused a whole report
  because of one note that it did not know, and called it damaged. Now it keeps the name (`Other`). Not `#[serde(other)]`, which reads such a
  name as well but forgets it: written again, the report would be another one.
- **To replace opcodes in a copy of the instructions also changes the data that code reads.** The first version read jump tables from the copy, and the
  entry 0x00bd became 0x00fe. Give such a walk the bytes of the contract.
- **Name only the first one on each way.** What it leaves on the stack is not known, so behind it a jump may land anywhere, and even the
  metadata counts as code. The first version named `SLOTNUM` and eight bytes of a digest. Now the code is walked once more with `INVALID`
  in the place of each such opcode, and only those that this walk gets to are named.
- Pitfall: my test for this passed without the second walk, too. It jumped behind the opcode with an empty stack, which leads nowhere, so there
  was nothing to name too much. A planted mistake showed it. The test puts an unknown value on the stack now and checks that the walk goes on.
- Pitfall: do not name such an opcode in a test. Whatever is undefined today can be in the table after the next merge; the tests ask the table.

# 2026-12-25: One access that is understood shows the type of a mapping's key

- Tried: types of storage variables in Vyper contracts (re-emit stream, no issue). They were all declared
  `uint256`, because Vyper stores whole words without the masks that the rules for solc read.
- Scope: `crates/evm-re/src/emit/vyper.rs`; Vyper contracts of the dev and blind holdout catalogs,
  against `vyper -f layout`; 11 releases from 0.2.4 to 0.4.3.
- Yield, right declarations, dev / blind holdout: variables .594 / .584 -> .964 / .951, mappings
  .149 / .143 -> .970 / .979.
- Why it works: the facts are those of the return types. A variable has the widest type that is written to
  it, and the key of a mapping the widest type that it is accessed with.
- What made the difference: a write that is not understood makes a variable unknown, and doing the same
  for keys lost most mappings with an address, as some access nearly always has a key that came through
  memory. But all keys of a mapping have one type, so those that are understood are enough. A wider key
  still counts: an address and a number together mean `uint256`.
- What looks like evidence and is not: a variable that is only set to 1 and 0 can be a `bool` or the lock
  against reentrancy. Locks are never in mappings, so only elements of mappings are declared `bool`.
- Mostly not found: flags outside of mappings, and variables that only the constructor writes.
- Nearly lost: before 0.2.16, structs in mappings are behind a second hash. The analysis did not report
  such slots, so the rule for them changed no skeleton and was removed. Together with the storage work of
  re-flow it does matter. "Changes nothing" was only true for one half of the code.
- Look at a merge of all open engine branches before removing a rule that seems to have no effect.
- Retry of: 2026-12-25-vyper-shows-types-at-the-entrance.md, which named this as worth trying
- Killed by: -
- Worth retrying: arrays, whose length only shows where the index is checked

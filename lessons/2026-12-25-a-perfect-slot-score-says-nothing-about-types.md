# 2026-12-25: a storage precision of 1.0 while most declared types are wrong

- Tried: scoring the types of the variables that skeletons declare, not just their slots, against solc's
  `storageLayout`.
- Scope: 400 verified dev contracts, 394 of the blind holdout, and two unseen generated catalogs of 140
  contracts, with all open engine PRs that were pushed by then.
- Yield: every variable is declared as `uint256` and every mapping as `mapping(uint256 => uint256)`. By
  `same_encoding`, 45% of the declared values and 6% of the mappings are right on dev, 47% and 6% on the
  holdout. The precision of the same slots is 0.99 or higher, and all of them compile.
- Retry of: no. It is the same mistake as in `2026-12-25-compile-rate-does-not-measure-recovery.md`, one
  level deeper: a default that is always valid passes every check that does not ask for its type.
- Killed by: -
- Worth retrying: yes, for other output with a default. Look at what the emitter writes when it knows
  nothing, and check that some score calls it wrong.
- Two more fields of the analysis were checked in the same way and need no score. The number of topics
  is right for all 2863 matched dev events. The compiler version is right wherever the code contains
  one: the only mismatch is a proxy verified as 0.8.0 whose metadata really says 0.7.6. Of the 87 Vyper
  contracts only the 11 of 0.3.7 and 0.3.9 contain one, none up to 0.3.1 or from 0.3.10 on.
- Evidence: `py/evm_atlas/skeleton_storage.py`, `corpus/idioms/storage/types-of-variables.toml`

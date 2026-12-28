# 2026-12-25: Taking every constant storage slot for a variable

- Tried: deriving the storage variables of any contract from its execution. The slot of each access is
  followed back through the preimages of the hashes in the same call frame, down to a constant.
- Scope: 2203 distinct dev codes that ran in 70 random mainnet blocks, all compilers; engine = `main`
  plus the open engine PRs.
- Yield: the first version reported 39 variables with a full-width constant slot as missed by the
  engine. 28 of them were label errors: the optimizer had evaluated `keccak(key . slot)` or
  `keccak(slot)` for a constant key, so the slot is an element of a known mapping or array, and the
  engine already said so.
- Retry of: no
- Killed by: no execution shows a hash that the compiler computed. Hashing pairs of constants from the
  code reproduces it, and a match cannot be a coincidence.
- Worth retrying: no; the fold is in `slot_trace.fold_precomputed`. Before listing a miss as an engine
  gap, check a new label against an independent one: with the fold, 1158 of 1162 variables derived for
  192 contracts are in the compiler's `storageLayout` with the same kind. The layout does not declare
  the other 4.
- Evidence: `py/evm_atlas/slot_trace.py`, `py/tests/test_slot_trace.py`

Related trap: an argparse option with `nargs="+"` keeps only its last occurrence. Repeating
`--exclude-db` therefore excluded one catalog and ignored the others without a message. The options
now add up.

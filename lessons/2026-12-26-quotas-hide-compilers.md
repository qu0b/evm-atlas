# 2026-12-26: compilers that no quota names are never measured

- Tried: counting which compilers the 924,526 mainnet compilations in Sourcify's export come from, and
  comparing that with the 6,188 contracts of the dev and blind catalogs.
- Scope: all row ranges of the export. Then a first draw of what was missing: 129 dev and 126 blind contracts.
- Yield: thirteen draws had no contract of solc 0.1 to 0.3 (44,642 deployments), solc 0.9, Solar, Fe, or
  Vyper 0.1 and 0.5. The sampler dropped them without a word, because it only looks at strata with a quota.
  - The engine work of the open PRs holds on all of them. On the blind half: selectors 1.0 / .997, every event
    and error whose constant is in the code, 253 function bodies right and 0 wrong.
  - Two errors were in the ground truth. Before solc 0.4.0 every function accepted ether, and ABIs do not say so:
    707 right labels on dev counted as wrong. Declared fallbacks are not in those ABIs either.
  - One gap is the engine's: Solar returns single words through scratch memory, so almost no return types are
    declared. Idiom `results-in-scratch-memory`.
  - Another gap is a regression in the open PRs: for EVM versions before Shanghai, Solar writes zero as
    `RETURNDATASIZE`, and the merged engine finds none of 594 functions in 29 generated contracts. `main` finds
    386. With `PUSH0` the merged engine finds all 996, `main` 805. Idiom `returndatasize-as-zero`. The 20 Solar contracts of dev do
    not show it. The blind half has it: 5 of 192 functions are missed, and none with that byte replaced (totals only).
    Compiling own sources with Solar showed the cause.
- Retry of: no
- Killed by: -
- Worth retrying: yes. Read `without_quota` in the output of each draw. A new compiler shows up there.
- Traps:
  - 12 random row ranges of 65 often had no old Vyper at all, which looked like "none left".
  - A label for "unknown compiler, version begins with a digit" put Solar into `solidity 0.8` and Fe into
    `solidity 26.1`.
  - Before calling an accuracy of 0 % an engine error, call the functions on the chain.
  - The first generated Solar contracts were broken: Solar leaves 20 bytes for an immutable address, and the
    generator wrote 32. The scores looked like a bad engine. Check that jumps lead to a `JUMPDEST` first.
- Evidence: `py/evm_atlas/sampling.py`, `py/tests/test_split.py`

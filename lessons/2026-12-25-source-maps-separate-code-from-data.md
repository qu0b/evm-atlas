# 2026-12-25: solc's source map tells where a contract's own code ends

- Tried: finding the end of a contract's own code without the engine's help, to judge the operation
  counters (`create_count`, `selfdestruct_count`, ...) that every report contains and no score covered.
  The source map has one entry per instruction and none for data, so counting its entries is enough.
- Scope: 160 generated contracts from solc 0.4.23 to 0.8.39, and the 1114 verified solc contracts on dev
  and the blind holdout. Engine = `main` plus the open engine PRs.
- Yield: the count ends exactly at the separator that solc writes after the code in all generated and
  1106 real contracts. It showed that counters include constants and embedded creation code: 29 of 57
  reported creations and 6 of 13 self-destructs are true on dev, 34 of 75 and 11 of 18 on the holdout.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for anything else that is reported with an address. Two limits: Vyper's source maps
  have another format, and some maps of solc before 0.4.17 do not fit the code. The latter are detected,
  because the byte behind the last instruction is then no separator.
- Evidence: `py/evm_atlas/code_truth.py`; `code` in the output of `eval`.

A lookup by address needs three tables of Sourcify's export, 64 million rows each for two of them. DuckDB
finds the source maps of 1348 contracts in 72 seconds. Pick the compilation by name and version, because
one address can have several.

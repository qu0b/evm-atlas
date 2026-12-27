# 2026-12-26: the key of a table already counts every row once

- Tried: a catalog of mainnet's kind, 5 million addresses and 100,000 codes in 2.9 GB, through every
  command that reads or extends it. All earlier runs of this size used segments, never a catalog.
- Scope: `stats`, `query-selector`, `progress show --db`, `dataset export-indexed`,
  `dataset export-sourcify-refs`, and `ingest-jsonl`, against the state of `main` (7aa1638).
- Yield: one fault. `progress show --db` took 753 MB (2,326 MB on `main`), about 10 GB for mainnet's
  70 million addresses. It shared the code for segments, where rows repeat, and so kept each address
  to count it once. In a catalog the address is the key of the table: no row can repeat it, and
  counting while reading gives the same report, byte for byte, with 207 MB. What is left is the set
  of indexed blocks, which has an end.
- Nothing found in the others: the exports take 14 and 20 MB (973 and 5,297 MB on `main`), and adding
  2,000 rows takes 0.7 s in a catalog of 4,000 codes and 1.3 s in this one. For 143 contracts,
  `ingest-jsonl` needs 0.4 % and `reanalyze` 1.0 % more instructions than on `main`. CPU time was no
  use for that: single runs next to other work differed by up to 13 %.
- Retry of: no
- Killed by: -
- Worth retrying: no. Before sharing code between two sources of rows, ask which of its steps the
  second source needs. Not run: all 70 million addresses.
- Evidence: `crates/evm-store/tests/catalog_memory.rs` counts the allocated bytes: 122 for each
  address before, none now

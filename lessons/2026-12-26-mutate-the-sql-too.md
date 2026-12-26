# 2026-12-26: Rules that are written in SQL need mutants too

- Tried: extending the mutation testing of `evm-store` (see "Compile all mutants once") to its SQL.
  The first program changed only Rust expressions, so it said nothing about "the newest block wins",
  which chain an export covers, or whether new index rows of one contract leave the others alone.
  These rules are SQL texts. Each text is now chosen at run time from the original and its variants
  (conditions, orders, assignments, keys, references, defaults). Variants that SQLite cannot parse on
  the real schema are dropped, because every test would notice them and prove nothing.
- Scope: all SQL of `crates/evm-store/src`; `crates/evm-atlas-cli` has none.
- Yield: all 158 variants judged, 41 not noticed by the 286 tests that passed without one. No fault
  in the code. Four new tests notice 33 of these: analyzing a contract again must leave the same
  rows as in a new catalog (nine columns, such as the compiler and the kind of proxy, could have
  kept old values), exports must not depend on the order in which a catalog was filled, the first of
  two equal results is credited, and the schema refuses unknown contracts and repeated keys. The
  last one had no test at all, although Python writes to the same tables. The other 8 change speed,
  durability, a time that nobody reads, an order without effect, or repeat a default of SQLite.
- Two mistakes of the tool looked like results. A `'"'` in the Rust code was taken for the start of
  a text, so the statements behind it silently had no variants; it now fails if SQL is left over. And
  two versions of a program built in one target directory were the same binary, so their outputs were
  equal. A list of what is covered has to be compared with the source once.
- Retry of: no
- Killed by: -
- Worth retrying: yes, after new SQL. The rest of the code has no other embedded language.
- Evidence: PR #347

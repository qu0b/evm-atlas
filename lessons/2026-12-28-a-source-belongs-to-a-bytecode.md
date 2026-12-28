# 2026-12-28: A verified source belongs to a bytecode, not to an address

- Tried: let `ingest-jsonl` store what others know about a contract (verified source, decompilations), so that the Python
  tools need no SQL for it.
- Scope: the seven callers of `ingest_verified_contracts` in `py/evm_atlas`, and all 5,362 verified records of the dev
  catalog.
- Yield: the Python function stores the row, asks which code its address has, and gives the source to that code. If the
  catalog has newer code for the address (`CREATE2` after `SELFDESTRUCT`, dumps in any order), the newer code gets the
  source of the older one, and the older one gets none. Two rows of two bytes are enough to see it. A row that has both the
  bytecode and the source cannot do that. The function also kept the name of the first provider when it replaced a record.
- Three faults of my first versions, which all their tests passed:
  1. It demanded a JSON object for the stored sources. Six real records have a list of file names from an early version of
     the tools. The documentation of `export` said all along that the content of that field is up to whoever stores it.
  2. It answered rows in batches of 1,024. The contract promises a record "without waiting for more input", so a client
     that sends a row and waits would have waited forever. `analyze --input` had the right mechanism already.
  3. Any exact match replaced any other record, also one without sources. `export` leaves the sources out unless they are
     asked for, so its own record, sent back, deleted them. A test demanded that: "the new one replaces all of the old one,
     also where it knows less". A reviewer found it by sending the output of one command to the other, and also that my
     first repair was wrong: it put sources before exact matches, so a source that nothing confirms could replace a
     confirmed record. Now exact matches come first, then sources, and a test goes through all pairs of kinds.
- Retry of: no
- Killed by: -
- Worth retrying: before a command joins a documented interface, read the promises of that interface one by one and write a
  test for each. Send real data through a new check before you trust its rules. If two commands use the same record, send
  every form that one can print to the other and compare the catalog before and after.
- Evidence: `a_source_belongs_to_the_bytecode_in_its_row`, `each_row_is_answered_before_the_next_one_is_sent`, and
  `the_better_of_two_records_stays_in_whatever_order_they_arrive` in `crates/evm-atlas-cli/tests/cli_ingest_known.rs`.

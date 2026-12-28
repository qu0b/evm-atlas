# 2026-12-28: An empty list is taken for an answer

- Tried: read the records of the NDJSON contract (#22) as the author of a client, before anything depends on them.
- Scope: `crates/evm-atlas-cli/src/api/v1.rs`, with the binary and hand-written programs of 4 to 80 bytes.
- Yield: 4 faults that its 11 tests did not show.
  - A contract that logs a topic nobody can know had `"events":[]`. One that jumps to where the caller says, with a
    `DELEGATECALL` in its code, had `"kind":"none"`. One that forwards to an address and to a storage slot had
    `"static_target":null`. The engine reports all three (`unlisted_logs`, `targets_incomplete`, `targets`), but the
    record left it out. The fields are in the first version now: added later they would be optional, and a missing one
    could mean "none" or "an older engine".
  - An argument that is not UTF-8 made every command panic with exit code 101: `std::env::args` panics on it, and the
    code that answers a usage error read the arguments with it.
  - One line of the input that is not UTF-8 ended the run, because `BufRead::lines` returns an error for it. A dump
    with one damaged line would have lost everything behind that line.
  - A damaged file was reported as `io`, although reading it had worked.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each new record type. Ask of every list: what does the engine know about its completeness, and
  can a client see that? And send one input that is not text.
- Evidence: `crates/evm-atlas-cli/tests/cli_contract.rs`.

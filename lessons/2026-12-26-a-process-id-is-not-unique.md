# 2026-12-26: a process id is not unique, and unknown fields are published

- Tried: reading the code of #347 again for what its tests cannot show, then reproducing each
  suspicion with the binary.
- Scope: `segment.rs`, `dataset.rs`, `dataset/`, `progress.rs`, `lib.rs`, and `read_only.rs` of
  `crates/evm-store`.
- Yield: three faults.
  - **Temporary files were named after the process id.** In containers the ids repeat. Two containers
    that wrote 60 segments each into one shared directory lost 76 of 120, and 22 of the 44 files that
    were left did not have the content that their name, a hash, promises. `create_new` instead of
    `create` solves half of it. The other half: a file that was renamed must not remove its old name
    later, because another process may use that name by then.
  - **Readers ignored unknown fields, but `promote` copies whole rows.** So a staged reference with a
    field `sources` published third-party source code, also with `--confirm-refs`, which compares only
    the fields it knows.
  - **An outer join turned "not on this chain" into "on this chain, address unknown".** The export of
    Sourcify references for a chain that the catalog has never seen listed 1,900 contracts, and a
    rollup showed 100% coverage.
- Retry of: no
- Killed by: -
- Worth retrying: yes, reading. The tests of overlapping promotions used threads and processes of one
  machine, where ids differ, so they could not find the first fault.
- Evidence: branch `work/store-cli-segment-streaming`, tests `a_temporary_name_can_be_used_again_at_once`,
  `every_text_of_a_reference_is_short`,
  `a_verified_contract_is_only_exported_for_chains_where_it_is_known`.

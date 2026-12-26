# 2026-12-26: an exact match says nothing about the constructor

- Tried: submissions whose source says something false, against `verify-submission --solc` (found by the auditor role, fixed by store-cli).
- Scope: a target whose constructor gives everything to a fixed address, and the same source with `owner = msg.sender` instead. Then a target with other bytes in the digest of an embedded contract, which the code reads as an address.
- Yield: both were accepted, and no report mentioned it. The first one is even T0 ("exact") if the contract has no metadata, because only the code that the constructor returned is compared. The second one is T1 with "32 embedded metadata digest bytes". The report has two new fields: `not_checked` names the parts that the tier says nothing about (the constructor, the functions for T3, the sources if no compiler ran), and `source_digests` has the masked digests that differ, as `immutable_values` already has the immutables. The text output prints all three; it had only counted the bytes before.
- Why the tier stays the same: it belongs to a `codehash`, and one runtime code can come from many constructors. Two tokens with the same `codehash` can have different owners. So a constructor can only be checked for an address, against the code that created it.
- Retry of: no
- Killed by: nothing. The reports of the promoter are not published, so its records have `not_checked` as well (see `2026-12-26-names-and-comments-need-a-digest.md`).
- Worth retrying: yes, for each thing that a comparison skips. Ask what a dishonest submitter would hide there, and print the value instead of its size.
- Evidence: `crates/evm-atlas-cli/tests/cli_verify_report.rs`, both tests fail without the change.

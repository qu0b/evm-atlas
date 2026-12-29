# 2026-12-29: a frozen report protects only the fields that are written in it

- Tried: is a stored report of version 2 still read in full if somebody renames a field of it? The only frozen sample was one of version 1, a tiny
  dispatcher without metadata, events, or proxy targets
- Scope: `crates/evm-re/src/analysis/`
- Yield: a report of version 2 is frozen, written by the engine for a contract that was made to fill the fields. In a copy of the engine with 13 renamed
  fields, the test with the old sample passes, and the new one misses all 13
- Retry of: no
- Killed by: -
- Worth retrying: with each new version
- Evidence: `v2_sample_keeps_every_field`, `v2_kinds_keep_their_names`
- **The fields that admit a gap are the ones that vanish without an error.** `unlisted_logs`, `unresolved_storage_writes`, and `targets_incomplete` are left
  out if there is nothing to admit, so a reader takes a missing one for "nothing". Renamed, every stored report would claim to be complete.
- **`Option` fields vanish as well, without any attribute:** serde reads a missing one as `None`. In the metadata, that is all we know about the compiler.
- **What counts is that the name is in the sample.** `"static_target": null` protects this one field, but `"metadata": null` hides all fields of the metadata, and
  an empty list those of its entries. So fill every field, and compare the whole report after reading and writing it.
- Pitfall: I had written that `null` does not count. The copy with the renamed fields said otherwise, a minute later.

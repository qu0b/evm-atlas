# 2026-12-26: a quoted text is still untrusted

- Tried: hostile text in every field of a submission bundle, printed by `verify-submission`, and a
  stored blob that expands to 1 GiB (standing `store-cli` role)
- Scope: 11 fields, each with and without a compiler; every read of `bytecodes.bytecode_zstd`
- Yield: escape sequences from four places reached the terminal: the codehash, a source name, the
  SPDX line, and the source line that a compiler message quotes. The names in reports had been
  cleaned before, field by field, and errors had been forgotten. They are cleaned where they are
  printed now, once for all commands. Reading a blob of 33 kB took 1,057 MB, because its hash is
  known only at the end; it stops after 16 MiB now and takes 34 MB.
- Retry of: 2026-12-26-stored-code-has-no-checksum.md, which left out the size
- Killed by: -
- Worth retrying: yes, for each new command that prints something from a bundle, a segment, or a node
- Evidence: `cli_untrusted_text.rs`, `stored_code_is_not_decompressed_beyond_the_largest_size`. The
  first version of the latter passed without the limit, too, because the size was also compared
  after reading everything. A blob without its end tells the two apart.

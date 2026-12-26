# 2026-12-26: a compressed file holds more than its content

- Tried: looking for ways around the rule that staged references must not publish source code, which
  so far looked at rows and texts only.
- Scope: `promote_segment` and `write_segment` in `crates/evm-store/src/segment.rs`; all of `verify/`
  was read as well, without a finding.
- Yield: three faults.
  - **A zstd frame that decoders skip was published with the segment.** `promote` checked the
    decompressed rows, then copied the compressed bytes. 1.5 MB of source text in such a frame passed
    every check, and up to 16 MiB were allowed.
  - **The same rows were promoted once for each way of compressing them.** Names are hashes of the
    compressed bytes, so four files with one content became four segments.
  - **Our own exporter compressed unlike everything else.** Flushing a `BufWriter` also flushes the
    encoder below it, which ends a block early. Same rows, same level, another hash.
- Retry of: 2026-12-26-a-process-id-is-not-unique.md, which closed the way through unknown fields
- Killed by: -
- Worth retrying: no. Publish what was checked, not the file it was found in: decompress and compress
  again. Errors of the reader must then be told from those of the writer, because the owner can damage
  the file after the check, and that must reject one segment and not end the promotion.
- Later, the same fault once more: the runners drop `outputSelection` and `compilationTarget` from the
  settings of a bundle, but the published bundle still had them, with any text inside. What a check
  skips and what is published must come from one list. Test:
  `a_published_bundle_has_the_settings_that_the_compiler_gets`.
- Not covered: solc up to 0.5.0 ignores nested settings that it does not know, and newer versions
  ignore libraries and remappings that nothing uses, so text in them is published, like comments.
- Not covered: white space between the parts of a row, and texts of up to 256 bytes, are content.
- Also: the 95 installed `solc` versions from 0.4.4 to 0.8.39 were asked to import a file from outside
  their directory. None did, so error messages do not quote files of the host.
- Evidence: branch `work/store-cli-segment-streaming`, tests
  `only_the_content_of_a_staged_segment_is_published`,
  `a_source_that_cannot_be_read_is_not_an_error_of_the_copy`

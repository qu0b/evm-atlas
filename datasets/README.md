# Dataset releases

Keep bulk data off git. Publish append-only `<sha256>.ndjson.zst` segments as release assets
or on HTTPS mirrors. Never publish verified source text, private endpoint details or secrets.
Use only redistributable bytecode per [the data boundary](../ARCHITECTURE.md#data-boundary--datasets).

Commit only the release manifest at `manifests/<dataset>/<release>.json`. Its `dataset` and
`release` match the path. Use lowercase alphanumeric release names with optional hyphens
between words. The [schema](manifest.schema.json) requires a nonempty `segments` array:

- `first` and `last` are inclusive keys. Use 20-byte addresses for `addresses` and 32-byte
  runtime codehashes for `bytecodes` and `ground-truth` (ABI and compiler metadata).
  Write lowercase `0x`-prefixed hex. Sort segments by key; the next first must exceed the
  previous last. Gaps and single-key segments are valid.
- `sha256` hashes the compressed bytes. `content_sha256` hashes the exact decompressed
  NDJSON bytes including line endings. Both are 64 lowercase hex digits without a prefix.

Run `python3 corpus/tools/validate.py` from the repository root for offline shape, path and
range checks. Before publishing, verify both digests against the actual segment and check
each bytecode row's Keccak against its codehash. The offline checks do not download data.

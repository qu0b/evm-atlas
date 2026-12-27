# 2026-12-26: stored code has no checksum

- Tried: flip one bit in the compressed bytecode of 200 mainnet contracts in a catalog, then read them
- Scope: `bytecodes.bytecode_zstd`. SQLite has no checksum for its pages, and `zstd::encode_all`
  writes none into the frame.
- Yield: 159 of 200 gave other code without an error. `promote` rejected the bundle of a contributor
  because of that, `emit` and `disasm` described a contract that does not exist, and `reanalyze` would
  have stored it as a new one. The key of the row is the hash of the code, so comparing them finds all
  200, and needs no new column. Adding the contract again did not help, because the existing blob was
  kept; now it is replaced.
- Retry of: no
- Killed by: n/a
- Worth retrying: no
- Not covered: Python reads the blobs by itself and does not compare them. The stored analysis and the
  index of selectors and events are not protected; `reanalyze` writes them again.

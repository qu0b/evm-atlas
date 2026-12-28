# 2026-12-26: a limit for HTTP answers

- Tried: limit the size and time of what the Python client reads from nodes, Sourcify, and LLM servers.
- Scope: `rpc.py`, `sourcify.py`, `source_truth.py`, `mutability_truth.py`, `llm.py`.
- Yield: 65 KB from a local test server took 4 GB of memory before. `httpx` expands zstd as soon as the
  `zstandard` package is installed, and this project needs that package to read bytecode. Now such an answer is
  refused after 6 MB, and a gzip answer that expands to 1 GB after 192 MB.
- Killed by: the first idea, the 16 MiB that the Rust client allows. The accounts of one mainnet block with
  their code are 22 MB of JSON, so `sample-active` would have failed. The limit is 128 MiB.
- Worth retrying: yes, for JSON that is small but takes many times its size as Python objects, such as a list of
  empty lists, and for a server that sends its headers byte by byte. Neither is limited.
- Evidence: `py/tests/test_limits.py`. Sizes are from 14 random blocks of an active-contract catalog.

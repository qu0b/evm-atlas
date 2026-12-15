# Bytecode catalog

Run `python3 corpus/tools/validate.py --index` from the repository root for a Markdown table.
Keep the generated index out of git. `bash scripts/ci/corpus.sh` validates the catalog and
[dataset manifests](../datasets/README.md) offline with Python 3.11 or later.

Add one TOML file per pattern under `idioms/<category>/<slug>.toml`, at most 32 KiB.
Copy [a small dispatcher example](idioms/dispatch/solidity-equality.toml). Use only these fields:

- `id`: `<category>/<slug>` with lowercase letters, digits and single hyphens between words.
- `kind`: `idiom` for a recurring construction or `failure` for a gap in analysis.
- `description`: one line explaining the pattern and what the analyzer sees or misses.
- `status`: start at `observed`, move to `in-progress` when work begins, then `handled`
  once verified or `wont-handle` with the reason in the description. Keep the ID and kind stable.
- Exactly one of `bytecode` (nonempty whole bytes) or `codehash` (32-byte Keccak of runtime
  bytecode). Both use lowercase hex with `0x`. Use a hash when redistribution is not permitted.

The initial examples are hand-assembled, including the proxy patterns from the Rust tests.
For new examples follow the [licensing rules](../ARCHITECTURE.md#data-boundary--datasets).
Check observations with `cargo run -p evm-atlas-cli -- analyze <bytecode>` before publishing.
Validation checks structure, not analyzer behavior. Golden evaluations live separately in `golden/`.

# 2026-12-25: Storage does not name every implementation

- Tried: comparing the implementation that `evm-atlas fetch` records with the contract that each proxy delegates an unknown call to, on an archive node at the block of the catalog (store-cli).
- Scope: 248 contracts of an off-git dev catalog that the engine on `main` classifies as proxies; `crates/evm-atlas-cli/src/cmd/fetch.rs`. 138 of them forward the call.
- Yield: 85 right, 52 missing without a message, 1 other address. With a traced call where storage gives no answer: 137 right, 0 missing, 1 other address. The targets of the missing ones are in a slot with a name of its own (`main` does not report it), returned by a registry, packed at another offset, or immutable. On 2026-12-28, `main` had 129 right, 7 missing, and 2 others; with the trace, all 138 are right.
- Retry of: no
- Killed by: -
- Worth retrying: no. The one other address was a proxy with two implementations, one for its admin in the EIP-1967 slot and one for everybody else. With the engine of 2026-12-28, which reads more slots, there were two of them, so storage alone does not even decide if it has an answer: when two slots name different contracts, `fetch` asks the node as well. When reading a `callTracer` result: compare the input with the calldata, or a library counts as an implementation; and do not parse all of it, because contracts that call themselves nest deeper than `serde_json::Value` accepts.
- Evidence: branch `work/store-cli-fetch-implementation`; tests in `crates/evm-atlas-cli/tests/cli_fetch.rs`. 44 of the 52 found by tracing are also found by reading storage or code with the engine of PR #336; the trace is not independent of the comparison for the others.

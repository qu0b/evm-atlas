# 2026-12-26: ask the compiler only for the contract that is compared

- Tried: requesting only the submitted contract from solc in `verify-submission`, not all contracts of the bundle (store-cli).
- Scope: `{"*": {"Name": [...]}}` instead of `{"*": {"*": [...]}}` as `outputSelection`, on every local release of solc with `--standard-json` (0.4.11 to 0.9.0), Solar 0.3.0 and 0.3.1, and real inputs of the dev catalog.
- Yield: a good submission is no longer refused because another contract in its sources does not compile. "Stack too deep" in a contract that nobody submitted did that. Less CPU time, most of all with `viaIR`; the numbers are in the pull request.
- Why the code stays the same: each contract is generated on its own, and the IDs in the names of `viaIR` functions come from the parser, which still reads every source. Real inputs were compared, code, metadata, and list of sources.
- Limit: before 0.5.9 this form gives no output and no error, so these releases still compile everything. `{"File.sol": {"Name": [...]}}` works in all of them, but it would hide that a second file has a contract with the same name, which is an error now.
- Retry of: no
- Killed by: nothing, it is in use from 0.5.10 on.
- Worth retrying: no.
- How to find such a boundary: one tiny input on every supported release takes two seconds and is exact. The sample of real contracts only showed that some old releases differ.

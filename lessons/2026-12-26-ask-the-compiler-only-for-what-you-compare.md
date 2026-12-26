# 2026-12-26: ask the compiler only for the contract that is compared

- Tried: requesting only the submitted contract from solc in `verify-submission`, not all contracts of the bundle (store-cli).
- Scope: `{"*": {"Name": [...]}}` instead of `{"*": {"*": [...]}}` as `outputSelection`, on every local release of solc with `--standard-json` (0.4.11 to 0.9.0), Solar 0.3.0 and 0.3.1, and real inputs of the dev catalog.
- Yield: a good submission is no longer refused because another contract in its sources does not compile. "Stack too deep" in a contract that nobody submitted did that. Less CPU time, most of all with `viaIR`; the numbers are in the pull request.
- Why the code stays the same: each contract is generated on its own, and the IDs in the names of `viaIR` functions come from the parser, which still reads every source. Real inputs were compared, code, metadata, and list of sources.
- Limit: this is only used from 0.8.4 on. Before 0.5.9 this form gives no output and no error. From 0.5.9 to 0.8.3, solc stops with "Compiled contract not found" if the contract creates another one, or reads its `creationCode`, in a function of a library or (since 0.7.1) outside of all contracts. `{"File.sol": {"Name": [...]}}` works in the oldest releases, but it would hide that a second file has a contract with the same name, which is an error now.
- My first version began at 0.5.10. The smallest input that shows whether the option exists passed on all of these releases, and so did 182 real inputs. One of 554 contracts in a sweep failed, with 0.7.1. After that, seven ways to need the code of another contract, on each of 69 releases, gave the exact range in under a minute.
- Retry of: no
- Killed by: nothing, it is in use from 0.8.4 on.
- Worth retrying: no.
- What to take from it: "the option works" and "the option works for every contract" are two questions. For the second one, list what a contract can need from the others, and compile each on every release.

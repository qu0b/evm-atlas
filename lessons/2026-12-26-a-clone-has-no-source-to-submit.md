# 2026-12-26: minimal proxies count as open work, and no submission can close it

- Tried: asking which contracts the verification tiers can never reach (store-cli).
- Scope: 1,440 random mainnet blocks from 46,147 on, with all contracts that transactions and internal calls create (`trace_block`); `verify-submission` of `evm-atlas`; Sourcify's API.
- Yield: of 4,991 created contracts with code, 2,979 are exact EIP-1167 clones: 60 % (95 % interval 46 % to 70 %). They have 126 of the 522 different codes in the sample, 24 %. The share of all codes on the chain can differ, because repeated codes thin out as a sample grows. Sourcify lists none of 120 of these clones, but 39 of the contracts they forward to.
- Why no source reaches them: the verifier compares the runtime that the compiler prints. A clone is written by assembly in a factory, and the compiler does not print it as the runtime of any contract. Yul could describe one, but a bundle cannot be in Yul. Four Solidity sources for one clone (a constructor that returns its exact bytes, two fallbacks that forward to the same address, an empty contract) are all rejected.
- What follows for `progress.json`: each clone of another implementation has a codehash of its own and stays "unresolved" for ever. The verified contracts of our catalogs cannot show this, because they were drawn from Sourcify, which lists none of the sampled clones.
- Retry of: no
- Killed by: nothing is changed. Whether a clone is covered together with its implementation is a decision for the owner, and segments of indexed contracts would have to say what a clone points to.
- Worth retrying: yes, after that decision. The template and the address in it are the whole code, so the rule can be exact: no guess and no compiler is needed.
- How to count: resample blocks and not contracts, because one block can create hundreds of clones. With contracts as the unit, the interval would be far too narrow.
- Evidence: branch `work/store-cli-segment-streaming`; `evm_re::proxy` names these contracts `eip1167_minimal_proxy`.

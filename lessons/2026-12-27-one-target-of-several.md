# 2026-12-27: a proxy has as many targets as an unmatched call can reach

- Tried: `ProxyInfo.targets` lists every place whose code an unmatched call can run on the contract's
  storage, and `targets_incomplete` says that some way could not be followed. Before, the walk found all
  of them and the report kept the one that names the kind. `if (msg.sender == X) impl = other` in front
  of a standard EIP-1967 forward gave the same report as a plain proxy.
- Scope: `crates/evm-re/src/proxy/**` and the header of the skeleton.
- Yield: 22 hidden targets, compiled by two compilers and each run in go-ethereum's `evm`: none was in
  the report before, now all 44 builds show the target, say `unknown`, or admit an unfinished way. No
  other field changes in 9,221 mainnet contracts. 3 of 85 dev proxies have two targets, and all three
  are real: separate logic for the admin, a diamond with a fallback address, an EIP-7702 default.
- Notes for the next change here:
  - Two shapes in our own code drop facts silently: a set of which one element is printed, and a `None`
    that nobody counts. Search for them before a hostile contract does.
  - One unused selector does not stand for all others. A test that names one selector leads to a
    function. A range, one byte, or a remainder divides the unmatched calls, so both ways count.
  - A `DELEGATECALL` with other calldata gives away the contract just the same, and so does `CALLCODE`.
  - Zero and the precompiles are no targets. Listing them would have warned about two harmless beacons.
  - The first version decided "is this a test of the selector" by recursion through the operands. Shared
    operands make that exponential. It is one field per value now.
- Not covered: a way that only a named selector takes. That is a function, which the report lists.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-proxy-forwarding`, `tests/fixtures/proxy_forwarding/second_ways.txt`

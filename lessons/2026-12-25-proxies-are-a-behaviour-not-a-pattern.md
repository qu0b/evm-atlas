# 2026-12-25: a proxy is a behaviour, not a byte pattern

- Tried: replacing the proxy heuristics (a slot constant or `CALLDATACOPY ... DELEGATECALL` somewhere
  in the code, or any `DELEGATECALL` in at most 2048 bytes) with a bounded evaluation from PC 0. It
  asks whether a call with an unused selector reaches a `DELEGATECALL` that passes the caller's
  calldata on, and traces where the target address comes from.
- Scope: `crates/evm-re/src/proxy/**`. Ground truth was the `callTracer` output of an archive node
  for 300 dev contracts, 505 further dev runtimes, and 381 contracts scored only in aggregate.
- Yield: detection precision .66 -> .92, .90 -> .95, and .83 -> .92 in that order, with no recall
  lost. Forwarders whose current target resolves: 12 -> 19 of 24, 66 -> 88 of 96, 27 -> 42 of 46.
- Notes for the next change here:
  - The old false positives were factories, vaults, and routers. The proxy they contain is creation
    code that the contract never executes.
  - Traces undercount forwarders. Every remaining dev false positive was read by hand and does
    forward, but behind a flag, a transient-storage guard, or a target that is not set yet.
  - A diamond reverts on an unknown selector. To observe it forwarding, call a registered one.
  - solc keeps strings longer than one word in code data, so `keccak256("a.long.slot.name")` needs
    `CODECOPY` of a partial word. Vyper jump tables need a two-byte `CODECOPY` into zeroed memory.
  - The hand-written golden proxies `POP` the loaded implementation and delegate to `CALLER`. They
    still classify because an untraceable target falls back to the standard slot read on the way.
  - Most synthetic proxy tests could not forward anything: they underflowed the stack, or passed on
    zeroed memory because nothing copied the calldata. Execute hand-written bytecode once before
    asserting on it.
- Not covered: routers that forward only listed selectors to fixed addresses, targets packed above
  bit 0 of a slot (classified, slot not reported), and `CALLCODE` forwarders.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-proxy-forwarding`

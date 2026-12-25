# 2026-12-25: every scored contract is one that runs

- Tried: looking for wrong reports in a random sample of deployments instead of in the scored
  catalogs (re-core stream, no issue).
- Scope: every contract created in 2,500 random mainnet blocks from 4.0M to 26.7M, then in 900 others
  (1,240 unique codehashes together).
- Yield: 79 of the 1,240 hold data behind a `STOP` or `INVALID` at PC 0 (SSTORE2 and similar), and 59
  of those had a finding that came from the data: proxies, events, storage, selfdestructs. None of the
  610 dev, 2,441 active, or 548 generated contracts has this form. They were chosen because they have
  a verified ABI, were executed, or were compiled from source.
- Dropped on the way: cutting the code behind any halting instruction that no jump precedes. It is just
  as sound, but the 15 more contracts it covers had one byte of padding there and no false finding.
- Retry of: no
- Killed by: -
- Worth retrying: yes, with a new random sample, whenever the scores stop moving. A finding about bytes
  that cannot run is wrong without any ground truth, so no ABI is needed to spot it.
- Evidence: `work/re-core-data-contracts`, `crates/evm-re/tests/data_contracts.rs`

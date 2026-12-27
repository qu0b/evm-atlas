# 2026-12-26: a node does not say which chain it is on, unless it is asked

- Tried: running `fetch` for one contract against a mainnet node and then against a node of another
  chain, with the same catalog (store-cli).
- Scope: every writer of address rows (`fetch`, `ingest-jsonl`), `progress show --db`, and
  `dataset export-indexed`; real nodes of chains 1 and 8453, and a mock node.
- Yield: one fault. Addresses were always stored as chain 1. A contract that exists on both chains was
  exported as a mainnet contract at block 75,291,049, when mainnet was at 26,711,252. The newest block
  decides the code of an address, so no honest row could ever have replaced it. Now `fetch` asks for
  `eth_chainId`, and a catalog refuses addresses of a second chain.
- Retry of: no
- Killed by: -
- Worth retrying: no. One catalog for several chains would need the chain in the key of `addresses`.
- Evidence: PR #347; tests `fetch_from_another_chain_does_not_touch_a_mainnet_catalog` and
  `a_catalog_holds_the_addresses_of_one_chain`.

A column that is written with a constant looks like recorded data to everything that reads it. The
exporter and the check of staged references both compared `chain_id` carefully, and it could only ever
be 1.

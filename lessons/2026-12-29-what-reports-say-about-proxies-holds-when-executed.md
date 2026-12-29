# 2026-12-29: what reports say about proxies holds when it is executed

- Tried: running calls that no function takes against `proxy.targets`, the list of every place whose code such a call
  can run on the storage of the contract. re-core
- Scope: 17,782 different runtime codes (5,782 verified contracts of the dev set, 12,000 random ones of mainnet), of
  which 16,270 contain a `DELEGATECALL` or `CALLCODE` byte. 60 calls each in made-up states of the chain, no node, and
  2,500 to 6,000 calls for each contract with an open question. Engine: a merge of `main` with all open engine branches
- Yield: 0 missing targets. In 3,468 contracts, such a call delegated. In 3,442 of them, each target is in the list by
  its address or slot. In 24, the list has a description for it, such as "chosen by the selector", and 2 reports say
  that their list is incomplete
- Retry of: no
- Killed by: -
- Worth retrying: yes, after a change to `proxy/forward.rs`. It takes a minute
- Evidence: the numbers below

- **3,451 of the 3,456 listed targets were used by a call.** One of the other five belongs to a contract that only
  forwards calls that it sends to itself. The rest are targets that a call may reach by the code, and none did.
- **Values have to say where they come from.** Each storage slot and each answer of another contract got an address of
  its own, so the target of a `DELEGATECALL` names its slot. With values from a common pool, the first version
  reported 329 of 10,800 contracts, and all of them were right.
- **Only possible states count.** The next version let a call to address zero return an address, which is impossible.
  That gave false reports for beacons.
- **Some proxies want one caller.** Four forwarded nothing in 6,000 calls, and 160 to 270 of 2,500 when a quarter of the
  calls came from addresses in their code.
- One contract forwards all calldata with `CALLCODE`. Its target is listed and its kind is `none`, which is what
  `proxy_forwarding.rs` asks for: `CALLCODE` does not keep the caller.

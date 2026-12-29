# 2026-12-29: test networks have the code of the newest compilers, and larger contracts, before mainnet does

- Tried: 755 verified contracts of Sepolia and Hoodi, in random order from the newest 3,800 on Sourcify, through a merge of `main` with all open engine PRs.
  They are 456 distinct codes, 275 of them from solc 0.8.34 to 0.8.39. Compared with their ABIs and layouts, and with executions of all their functions in
  made-up states of the chain. All our catalogs hold mainnet code
- Scope: whole reports
- Yield: no fault. All 6,511 functions of the ABIs are found, and `payable` is right for each. No event is missing whose hash is in the code. 4,336 functions
  returned when they were executed: all 526 events that they logged are listed, no call was made that the counts deny, and no opcode was unknown. Written slots that
  the script could not place are elements of lists with a made-up length
- Retry of: no
- Killed by: -
- Worth retrying: yes, in some weeks. Amsterdam is live on both networks, but none of these contracts uses its opcodes, so no real code has shown yet that they are read right
- Evidence: -
- **Contracts above 24,576 bytes exist now** (one of 37,201 bytes, all 99 functions found). It reaches the limit of 24,000 states, and the slot
  is not known for 37 of its writes. Mainnet does not allow such contracts yet.
- **A verified compiler version is not always the one that built the code.** Sourcify calls it `match` instead of `exact_match` if only the metadata differs. In 51 of 126 such
  codes, the metadata names another release than the one that was used to verify them. For the 329 exact matches, the engine reads the right one each time.
- `GET /server/v2/contracts/{chain}?sort=desc&limit=200&afterMatchId={id}` lists the newest matches. It refuses after a few quick pages (429); single contracts,
  one request at a time, never did.

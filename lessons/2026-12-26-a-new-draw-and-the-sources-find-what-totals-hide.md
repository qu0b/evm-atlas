# 2026-12-26: Judging unlisted events and errors by the sources, on contracts nobody had scored

- Tried: `source-eval`, which looks for the events and errors that no ABI lists in the contract's sources,
  and a tenth draw of unseen contracts (231 dev, 244 blind).
- Scope: 4,799 verified contracts with the merge of the open engine PRs, 4,095 of them Solidity.
- Yield: on dev, all 141 unlisted items were right, so precision is 1.0 where the ABIs say .997 and .979. On
  the blind set 9 events were not. The new dev draw had one contract with the same fault, which gave the cause:
  before 0.4.22 solc keeps an internal function that only the constructor calls. If it deploys a contract, it
  is the only code that says where the data begins, and the engine asked only code that something mentions. With a fix for that
  (offered to #348), every unlisted item of both draws is right.
- What did not work at first:
  - "Declared in the sources" alone. Sources also declare what the contracts that this one deploys use: 52 of
    62 declared errors of an older engine came from embedded code. The end of the source map tells them apart.
  - "The constant occurs only behind the code" for events. solc moves long constants there, and 13 of 266
    events that the ABI lists looked embedded. The place that the analysis reports is right for all of them.
  - "The selector of a declared function is a call". Before 0.8.4, libraries named the internal function
    that encodes an error like the error.
- Killed by: -
- Worth retrying: yes, with the next draw. A fault in 4 of 4,799 contracts is in few draws of 240.
- Traps: look at an ABI's own items with each new rule. Every rule above looked right until it
  was asked about items that are known to be right.

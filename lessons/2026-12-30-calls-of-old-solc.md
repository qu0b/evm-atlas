# 2026-12-30: How old solc sends all gas and copies memory, and what enough gas hides

- Tried: counting where the walk behind a function body stops (140 dev contracts, 3,077 functions, 733 without a body), and taking the causes that have one rule of a compiler behind them.
- Scope: `crates/evm-re/src/emit/follow.rs`.
- Yield: 17 more bodies on 280 dev contracts (4,394 to 4,411), none lost, none changed. The getters `name()` and `symbol()` of tokens compiled before 0.4.7 are among them.
- Retry of: no
- Worth retrying: no; done. What is left of the large causes needs a design of its own, see below.
- Evidence: `tests/old_calls.rs`, with the same source in five releases.

## Two forms

- **`gas - 25050` is all gas.** Before EIP-150, a call for more gas than there was failed, so solc kept back what the call itself costs: 40 (700 from 0.4.11 on) and 10, 9,000 more with a value, 25,000 more if nobody had looked if the account exists. That gives eight numbers, and 280 contracts have no other one in front of a `CALL`. From 0.4.21 on it is plain `GAS`. Any other number is what the source says with `.gas(..)`.
- **A `CALL` of address 4 is a copy.** Up to 0.4.6, memory was copied with the contract that returns what it is given.

## Enough gas is a decision, too

The copy only happens if the call has 15 gas and 3 for each word. The first version checked that for the lengths that it tried, up to about 190 bytes. With `2 * words + 255` gas, texts of more than 7,680 bytes are not copied, and the body still said `return slot_2;`: wrong in 8 of 8 changed programs, and no real contract and no random call showed it. **Whatever is compared with a number that follows from a length has to be written down as a decision**, also if no instruction compares it but a contract that is called.

## What did not work

Conditions of which one way only fails (`require`) do not need to be followed inside of each other. With that, more than 16 of them behind each other are possible. It won 3 bodies in 89 contracts and lost 5: functions that had stopped early now used up the work that all functions of a contract share.

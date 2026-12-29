# 2026-12-29: A made-up name is as good as the real one

- Tried: count how often nobody knows the name of a function, and find out if a source with another name for it can
  still get the code of the contract. Without that, T3 is the best tier for such a contract.
- Scope: 1,200 random mainnet codes without clones, 848 of them with functions, and compiler inputs of real contracts.
- Yield: 432 of the 848 contracts have a function without a name in a collection of 916,000 signatures. The largest
  public one has 5.3 million functions, and 50 of 107 of these contracts still have a function that is not in it. So
  for about a quarter of the contracts with functions, nobody can write a source with the real names.
- Yield: of a name, only the 4 bytes of the selector are in the code. In 29 contracts of the older pipeline of solc
  (0.5.0 to 0.8.29) and 9 of via-IR, a function got another name with the same selector, and nothing changed but the
  metadata. In 20 more via-IR contracts all 78 internal functions got names that sort in front of all others, then
  behind them: no change either. `mine-name` finds such a name. One in 2^32 has the selector, so it takes minutes.
- Events: a topic has all 32 bytes, so no name can be made up, and 460 of 749 contracts with events have one that is
  not in the smaller collection. An `anonymous` event with the topic as its first indexed argument has the same code in
  53 of 56 small programs with the optimizer on (solc 0.5.17 to 0.8.28, both pipelines), and in none of 56 without it.
  The exception are events with two indexed arguments and one other, in the older pipeline since 0.8.0.
- Trap: the first comparison said that 55 of 58 sources get other code with another name. The pattern that hides the hash
  in the metadata was wrong, so a source with one more comment would have been "different", too. Two controls belong to
  each such comparison: a comment must change nothing, and a name with another selector must change something.
- Trap: a Keccak of my own with 2, 4, or 8 names side by side was slower than `tiny-keccak` with one (1.0 to 1.7 against
  2.0 million names a second and core), because the compiler did not turn it into vector instructions.
- Retry of: no
- Killed by: -
- Worth retrying: yes. `emit` could write an event without a name as an anonymous one, and faster hashing would need
  vector instructions by hand.
- Evidence: `crates/evm-store/src/sigs/made_up.rs`, `crates/evm-atlas-cli/tests/cli_mine_name.rs`.

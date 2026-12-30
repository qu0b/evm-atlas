# 2026-12-30: most sources have several contracts, and which one it is can be tried as well

- Tried: `new-submission` without `--contract`. It ended with an error as soon as the sources had several contracts,
  and 180 of 206 random compiler inputs of the dev catalog have several contracts or libraries, half of them in one
  file. Whoever has a project and an address had to know the name.
- Scope: `crates/evm-store/src/verify/settings.rs`. The compiler gives the code of all contracts at once, so each one
  gets the same rating as a way to compile the sources, and the best one is taken. For Vyper, each file is one.
- Yield: 18 of 18 random projects with 2 to 16 contracts, from solc 0.4.18 to 0.8.26, got the declared contract, all
  T0 or T1. So did 4 of 4 random projects of Vyper.
- Trap: the search for the settings was only tried with a stand-in for Vyper, and the real compiler has a rule that the
  stand-in did not have. Vyper 0.3.4 to 0.3.7 writes internal functions in an order by chance, so the verifier compiles
  up to 16 times until the order is that of the contract. The search did that for each EVM version: up to 224
  compilations instead of 14, several seconds each. My first repair was to do that only for code of the same length. It
  was no repair, because a draft with a wrong number has the same length, and that is the usual draft. A real one showed
  it within minutes. Now the search never looks for the order, and the verifier does it once, for the best way.
- Trap: a proven contract was shown as "84 %" or "90 %" alike, because its immutables are only in the target. Code that
  is proven is all the same, whatever the comparison of its text says.
- What stays open: if two contracts in the sources have the same code, the first one is taken. Only the digest behind
  the code can tell them apart, and it does if it is there. And the runs of four instructions go across the end of a
  function, so another order of the functions counts as a few differences. Runs that end where a block ends would not.
- Retry of: 2026-12-29-settings-can-be-tried-with-a-draft.md
- Killed by: -
- Worth retrying: no.
- Evidence: branch `work/store-cli-find-settings`, `crates/evm-store/src/verify/settings_tests.rs`.

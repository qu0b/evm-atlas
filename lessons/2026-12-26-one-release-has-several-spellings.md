# 2026-12-26: one release has several spellings

- Tried: verify contracts of compilers that no sample had before: solc 0.1 to 0.3 and 0.9, Solar, Fe,
  Vyper 0.1 beta, with their real compilers
- Scope: `verify-submission` and `dataset promote`
- Yield: the comparison of the code was right each time, the comparison of the version was not.
  - Vyper calls itself `0.1.0beta17`. Its binaries, its tags, and Sourcify say `0.1.0-beta.17`. All 18
    contracts were refused, all 18 are T0 now.
  - solc up to 0.3.6 prints `0.2.1-91a6b35f/Release-Linux/g++`, also for a nightly.
  - Solar 0.3.1 is `0.8.39`, like solc 0.8.39. It needs a name of its own in a directory of compilers.
  - Sourcify has `:Name` where solc did not know the file, for half of the contracts before 0.4.0.
  - A bundle in a language without a compiler counted as "not checked", so every `promote` failed
    until somebody deleted the file.
- Each of these gave an error that blamed something else, for example the machine. An error about a
  version should show both spellings.
- There are no official binaries of solc before 0.4.0, but JavaScript builds from 0.1.1 on.
  `scripts/dev/solc-from-soljson.cjs` makes them usable. Their number of optimizer runs is always 200.
- Result: 124 of 129 contracts reach T0 or T1. Three are Fe, one needs an unreleased Solar. One, of solc
  0.2.1, has the right functions and another layout.
- That one shows that old solc is not deterministic: the same source gives other code when it is
  compiled again in the same process. A new process matched 71 of 72 contracts, a second compilation in
  it fewer. So the wrapper compiles once. Trying several states, as for Vyper 0.3.4 to 0.3.7, would
  help 1 contract.
- Killed by: n/a
- Worth retrying: no
- Not covered: 0.1.1 and 0.1.2, which do not return the runtime code. Fe has no runner.

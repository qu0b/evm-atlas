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
- Understanding one more spelling opened a hole. The branch for `0.3.6-3fc68da5/..` returned before the
  rule about Solar, so a submission that claims `0.3.6+commit.3fc68da.solar.0.3.1` was T0 with solc 0.3.6,
  and its record named Solar as the compiler. A review found it on 2026-12-27. What holds for every
  spelling has to come before the branches for single ones.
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
- Nightlies: the list for Linux has 3, the one of JavaScript builds 2,014. The wrapper runs them, too, with
  `--standard-json`. All 13 nightly contracts of the 2,466 cached dev inputs reach T1. As a control, 36
  contracts of 0.5.17, 0.6.12, and 0.8.28 reach the same tier with the native and the JavaScript build.
- That control found what the nightlies could not show, because they are all older: builds since 0.6.2
  are WebAssembly, for which V8 reserves more addresses than the 4 GiB that the verifier allows. Node's
  `--disable-wasm-trap-handler` avoids it. V8's flags have no effect when they are set by the script.
- Not covered: 0.1.1 and 0.1.2, which do not return the runtime code. Fe has no runner.

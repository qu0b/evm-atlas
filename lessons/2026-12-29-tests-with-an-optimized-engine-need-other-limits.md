# 2026-12-29: tests with an optimized engine take half of the CPU time, but need other limits

- Tried: finding out what the tests of `evm-re` spend their time on, and what one option for the build changes, re-core
- Scope: `crates/evm-re/build.rs`, `crates/evm-re/tests`
- Yield: all tests run an engine without optimizations, which is most of the time that CI takes. With `opt-level = 1` for `evm-re` alone, building and running all of its tests takes 990 s of
  CPU time instead of 2,090 s. The time limits follow the level now. Otherwise each would leave three times as much room for a fault
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: the 119 test programs of `main` with the 28 open pull requests, green at both levels, overflow checks and debug assertions on. Without optimizations: 168 s to build and 1,922 s to run, on a quiet
  machine with 12 threads. With level 1: 483 s and 507 s
- **A line in the root `Cargo.toml` is the wrong place for it.** The engine and its tests take three times as long to build, after every change of the engine. Whoever changes a rule and runs one test
  would wait longer than today. A full run gains, in CI or before a push: `cargo test --workspace --locked --config 'profile.dev.package.evm-re.opt-level=1'`.
- **A limit in seconds belongs to a build.** At level 1, the places with a tight limit are 2.8 to 6 times as fast, so a limit is a third there. One is not: `hostile_literals_and_mappings_are_bounded` takes
  0.5 s at both levels, because all it does is hash, and `tiny-keccak` has a level of its own. Compare each place before dividing all of them.
- **A limit on the stack belongs to a build, too.** `deep_bodies` runs on 1 MiB, and frames are usually smaller with optimizations, so it leaves more room there. How much was not measured. Keep a
  run without the option somewhere.
- **What costs the time is not in one place.** In such a build, iterators, `Option`, and the checks inside of `core` are calls of their own. In a sample of twelve programs, the C library (allocating and copying
  memory) has 13 % of the time and no other function more than 4 %. So there is little to win by rewriting single tests.
- One profile is no profile of the suite. In one contract of `execution_oracle`, hashing took 40 % of the instructions, and `tiny-keccak` is 36 times as fast with optimizations (13.9 and 0.4 µs for 64 bytes).
  But it has 0.5 % of the time of that whole test program, and 2.4 % of the twelve that take the most time after it. So there is nothing to win with that crate.

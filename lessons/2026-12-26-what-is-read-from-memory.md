# 2026-12-26: what hashes, events, results, and errors read from memory

- Tried: naming the bytes that an instruction reads from memory in the functions that `ir::ssa` lifts. A mapping
  slot is then `keccak(key, slot)` instead of a hash of an address and a length. Memory is a set of pieces at
  addresses of the form "value plus constant", because nearly all code writes behind the free memory pointer.
- Scope: every function that the dispatcher analysis finds, in 1,667 dev and 1,700 blind contracts.
- Yield: 0 of 69,621 functions differ from their bytecode in 10 runs each. Every piece is compared with what is
  in memory at that moment, and so is every hash. With internal functions kept apart, the bytes are known for:

  | what reads memory | dev | blind |
  |---|---|---|
  | hashes | 97.1% of 85,997 | 97.6% of 107,970 |
  | events | 80.7% of 16,653 | 83.6% of 24,332 |
  | results | 78.4% of 33,407 | 81.1% of 51,220 |
  | errors | 79.6% of 209,559 | 78.5% of 226,488 |
  | calls | 64.7% of 32,957 | 65.5% of 42,997 |
- Retry of: -
- Killed by: -
- Why the pointer needs a proof: `mstore(ptr, x)` only leaves the scratch space and the pointer itself alone if
  `ptr` is at least 0x80. Code can store anything at 0x40, so this is assumed at first and shown for the lifted
  function: every value that was taken for a pointer is a constant of at least 0x80, or such a pointer plus
  numbers below 2^128, maybe rounded down.
- One write to an unknown address must not cost everything. At first, one gap in the proof took the trust from
  all loads of a function, and a quarter of the attempts on 240 dev contracts ended that way. Now only the loads
  behind the gap are doubted, and the function is lifted again without those. Known events went from 71.0% to
  80.7% on dev and from 78.2% to 83.6% on the blind sets, known calls from 56.8% to 64.7% and from 60.4% to 65.5%.
- Three faults in the first version of the proof. All probes, real contracts, and random programs had agreed
  with it. Reading it with the question "which code would make this step wrong?" found them:
  - `ptr & ~0xff` counted as rounding, but it turns 0x80 into 0;
  - a load whose address was 0x40 when its block first ran, and 0x40 or 0x60 later, stayed a load of the pointer.
    Only random programs show this one, a small program written for it passed;
  - "no access succeeds beyond 2^40" was used as the largest value of a pointer, also for `x & ptr`, where a
    larger pointer is fine because nothing is accessed there.
- The random programs had missed them because they had no rounding, no loop, and only one address per load. With
  those added, the first version failed within 3,000 programs. A fuzzer only tests what its generator can write.
- A sum of addresses overflowed and panicked in debug builds only. All fuzzing had used release builds, where it
  wraps without a word. Build fuzzers with `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true`.
- Code that a contract copies out of itself is constant, too. Vyper since 0.3.10 reads the address of a function
  from such a table, at a place that depends on the selector: `CODECOPY`, `MLOAD`, `JUMP`. In 128 Vyper builds,
  101 of 1,663 functions had an unknown jump before and 35 have one now. Only a run over all selectors in the
  code showed them, because the dispatcher analysis does not list what it cannot find.
- Not known, because the bytecode does not say it: legacy code does not check the size of a string that it
  copies, so an event behind that copy could be anywhere. Data of a length that is only known in a run
  (`bytes`, arrays, forwarded calldata) has no list of pieces at all.
- Worth retrying: yes, for data with a known start and a length that is a value.

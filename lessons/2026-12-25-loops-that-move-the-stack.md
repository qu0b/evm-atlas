# 2026-12-25: Following loops that change the stack height or write to arrays

- Tried: Finding the code behind Vyper 0.2 internal calls. The caller saves its variables, including
  its own return address, with a loop that pushes one word per turn. RC-CFA joined the turns and lost
  the address. Writes to `array[i]` then erased the return addresses kept in memory.
- Scope: `crates/evm-re/src/cfa/**`; 607 verified and 2,441 active mainnet contracts (dev), generated
  contracts, and one probe contract built with six versions of Vyper.
- Yield: In the six Vyper 0.2 dev contracts, functions with an unresolved jump went from 49 to 7.
  Functions that write state were labelled `view` in this code (`move` of the probe, on 0.2.4 to
  0.2.16).
- Retry of: 2026-12-25-constant-folding-needs-clobbers-and-widening.md (its widening of loops)
- Killed by: -
- What works: a context is told apart by the depth of each return address and of the stack's bottom,
  because joined stacks are aligned at the top. Numbers of different paths join into a range, and a
  write through a range only erases what it can reach. Only the first third of the states may open such
  fine contexts, at most 128 per block. Later ones are told apart by eight return addresses without
  depths, as before.
- Worth retrying: no for these variants:
  - fine contexts without a limit: in recursive functions every level combines return addresses and
    depths to more of them. One contract went from 6,872 states to the limit of 24,000, and on active
    dev 5 events were lost and 4 found;
  - only a limit per block (64 or 128): contracts just below the state limit still lose events on the
    merge with the other open PRs;
  - only a limit on the states: no score shows it, but small generated programs whose loops push a word
    per turn took nine times the CPU, because they always used it up;
  - a third level with three return addresses for blocks with many contexts: it loses 50 events;
  - only the depth of the first return address: the bytecode of our probe resolves, real contracts do
    not, because the address is in memory while the loop runs and the stack holds none;
  - the height of the stack alone: it works, but by accident it also tells callers apart that differ
    only below the eighth return address, and shared helpers get one context per call depth;
  - a limit on range joins per block: blocks inside a loop use it up for other reasons. It is enough
    to give up where a jump does not go forward, since every loop has one.
- Worth retrying: yes for a higher state limit, once states are cheaper. 48,000 finds 11 more events and
  16 more errors on active dev and loses none, but two tests fix the limit at 24,000.
- Watch out: once every jump is resolved, unreached code counts as dead. OpenZeppelin's `ShortStrings`
  keeps a storage fallback for long names that such a deployment never reads, so `_nameFallback` and
  `_versionFallback` are no longer reported there.
- Watch out: a path that no execution takes can hide a gap elsewhere. Legacy solc tests the result of a
  `try` twice, and following the impossible combination lost return addresses. Without it, one mapping
  was no longer found: `mapping(uint8 => mapping(string => ..))` at slot 0 had only been seen from code
  that was entered with an unknown state. The rule that a zero may end a string had rejected the hash
  of the outer key too.
- Evidence: `crates/evm-re/tests/cfa_const_prop.rs`,
  `crates/evm-re/tests/fixtures/const_prop/spill_probe.vy`.

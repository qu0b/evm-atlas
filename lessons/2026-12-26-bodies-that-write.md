# 2026-12-26: a write only needs to say which state a read belongs to

- Tried: bodies for functions that write to storage and emit events. Each write begins a new state of the
  storage, and each read belongs to one. An expression is written where it is used if the variable still
  has that value there, and otherwise the body keeps the old value right before the write.
- Scope: `crates/evm-re/src/emit/follow.rs`, `bodies.rs`.
- Yield: 2 -> 48 of 100 `nonpayable` and `payable` functions on dev have a body (25 -> 7,555), none lost.
  26,831 writing bodies of four sets were run next to the code with random storage: same result, same
  storage, same events. 2,224 of them never got past their conditions there, so only their failures agree.
- Notes for the next change here:
  - Do not try to order two writes to places that may be the same (`balances[from]`, `balances[to]`). Read
    the second one again after the first write, as the code does.
  - Two members of structs in one mapping are different places if they have different offsets, whether the
    keys are equal or not. Comparing the hashes first misses that.
  - An interpreter that compares results alone agrees with a body that forgets a write. Compare the
    storage and the events, and plant such mistakes first.
  - Random storage does not pass `msg.sender == owner`. Most comparisons of a call are those of the
    dispatcher, so change what the last ones compared. That halved the bodies that never returned.
  - A flag that is a comparison itself was negated without brackets (`!arg0 != 0`). Reading bodies never
    had one, and solc refused the only one that had.
- Not covered: calls that can change state, `STATICCALL` after a write (the other contract may ask back),
  `TSTORE`, loops, and events with data of unknown size.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-writing-bodies`, `crates/evm-re/tests/writing_bodies.rs`

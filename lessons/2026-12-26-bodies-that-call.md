# 2026-12-26: a call begins a new state of the storage, like a write to every slot

- Tried: bodies for functions that make a `CALL`. The states that order reads and writes also order calls:
  behind a call, every slot, balance, and code may be another one. The flag of a call is a word like any other,
  so the jump that solc makes on it becomes `require(sent0, "..")`, `transfer`, or a passed-on failure.
- Scope: `crates/evm-re/src/emit/follow.rs`, `bodies.rs`.
- Yield: 832 more bodies on dev and 1,007 on the blind holdout. All bodies of the changed skeletons were run next
  to the code: same result, storage, events, and calls.
- Notes for the next change here:
  - With states, a `STATICCALL` behind a write needs no rule of its own. The body makes it at the same point,
    so the other contract sees the same storage if it asks back.
  - The data that a call returns has any size. Following the code for five sizes shows nothing about the
    others: `returndatasize() == 1234` passes. The decisions on the way show at which sizes something can
    change, as for the lengths of arguments. Do this last, it takes up to 50 calls.
  - Without data, a `REVERT` that passes it on looks like `revert()`. Do not write the body from size zero.
  - `returndatacopy(0, 0, returndatasize())` overwrites memory up to a place that nobody knows. That is
    harmless only if the `REVERT` with exactly this data comes next.
  - With `--via-ir`, `transfer` jumps on the value to choose the gas. Both ways are the same call once the
    gas is compared with what the jump says about the value.
  - In the interpreter that compares bodies, one call in eight failed, and 10 of 24 bodies that ignored the
    failure passed. Let calls fail as often as they succeed, let some change the storage of the caller, and
    let static calls answer differently after a write. Otherwise none of these rules is ever at stake.
- Not covered: `data.length == 0 || abi.decode(data, (bool))` as in SafeERC20, calls with other amounts of gas,
  solc before 0.4.22, which does not pass failures on, `DELEGATECALL`, and creations.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-calling-bodies`, `crates/evm-re/tests/calling_bodies.rs`

# 2026-12-29: a jump that tests two things at once told the report only one of them

- Tried: executing every function whose label or presence changed between `main` and all open branches together, on 5,574
  verified and 12,000 random contracts (28 contracts, 421 functions, with and without a value)
- Scope: `Condition` and `binary` in `crates/evm-re/src/selector/dispatcher.rs`
- Yield: all agreed except three copies of one token written by hand. It starts with
  `if or(iszero(calldataload(0)), gt(callvalue(), 0)) { revert }`, and its 12 functions were `payable`. Two causes:
  - Of the two operands of an `OR` or `AND`, the walk kept one. Which one was decided by what a NONZERO word proves,
    also for `OR`, where only a zero says something. So `if or(callvalue(), xor(selector, X)) { revert }` lost the
    selector: no function in the report, and a fallback that does not exist. In the other order it lost the value.
  - `x > 0` was not known to be the same question as `x != 0`. Sources from before `payable` have it as well:
    `modifier noEther { if (msg.value > 0) throw; _ }`, in 4 of 5,782 verified contracts (solc 0.3). Their 8 functions
    were `payable`, and fail on mainnet for 1 wei.
- Retry of: no
- Killed by: no score could show it. Compilers test one thing per jump, and ABIs of solc 0.3 do not say what is
  `payable`. **Execute what changed, not only what is scored.** Each program needs a twin with the opposite check: a function
  that requires a value has the same jump with one `ISZERO` more, and must stay `payable`.
- Worth retrying: no. What remains are guards like `(x & y) | z`, where only parts are known: in 9,000 random guards with
  up to three jumps, no function is hidden without a word about other calls, and no label promises too much.
- Evidence: `crates/evm-re/tests/joined_checks.rs`

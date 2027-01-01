# A check for an overflow belongs to the expression behind it

**Context:** function bodies in skeletons can compute now (`+ - * / % ** ^ ~`, `&&`, `||`).

**What did not work**

- *Writing every check out.* `if (a + b < a) { _panic(0x11); } return a + b;` is exact, but nobody wrote it.
  137 of 470 new bodies on the dev set looked like that.
- *Dropping every check that looks like one of solc.* `a + b` in Solidity checks this sum, at the place where it
  is computed, with this failure. A check of another sum, one with another number, one that is followed by
  another way to fail, and one whose sum is only used sometimes all look the same from the jump alone.
- *Asking for every condition.* The first version wrote each condition to see what it computes, also where both
  ways end the same. That lost bodies whose condition no expression says and nobody needs.

**What works**

- A check is left out only if the next expression always computes exactly the result that it is about. All of a
  body is written with the checks of solc, or, if that fails, all of it in `unchecked` with its checks written
  out.
- `a * b / c` has two checks that fail differently, and the compiler decides which comes first unless the second
  needs the result of the first. So the two are left out together only if it does.
- `DIV` by zero is zero in the EVM and a failure in Solidity, also in `unchecked`. A quotient is written only
  where the divisor is known not to be zero, which includes the right side of `x == 0 || y == x * y / x`.
- Forms of the same check: `x > x + y`, `x > ~y`, `y > max - x`, `x + 1 == 0`, `x == max`, `max / x < y`.

**Reuse:** `crates/evm-re/tests/fixtures/computed_bodies/lookalikes.sol` has one function for each way to be wrong.

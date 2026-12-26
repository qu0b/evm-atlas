# 2026-12-26: what each Vyper release checks, and what it does not

- Tried: random contracts with random parameter lists, compiled by 20 Vyper releases from 0.2.3 to 0.5.0b1, against
  their ABIs. Every parameter, member, and element is read, so each wrong type is a fault (re-flow stream)
- Scope: `ir/params.rs`; a list counts as right only if all of its types are
- Yield, right / claimed / all: 458 / 545 / 679 to 644 / 644 / 679 on 135 contracts that no rule was written for. Dev 12,830 / 12,901 to 12,831 / 12,899 of 13,408, blind holdout 13,220 / 13,297 to 13,230 / 13,297 of 13,759.
  Real contracts gain little, because lists, structs, and `decimal` are rare in their parameters
- **What a release does not check, run as compiled code with a value that does not fit:**
  - Before 0.3.0 no member of a struct is checked, and no `decimal`. Both are taken for a `uint256`, and nothing in the
    code says otherwise. These functions are not in the numbers above.
  - Unread parameters at the end leave no trace before 0.3.4, since the size of the calldata is not compared.
- What was wrong:
  - **The size that is asked for changed twice.** 0.3.4 to 0.3.10 ask for the parameters and for the least that is behind
    each offset: one word for a list or text, and all heads for a struct. Since 0.4.0 only the parameters count. Runtime
    code since 0.3.10 does not name its version, so one function that contradicts the older rule decides for the contract.
  - **0.4 copies its table of selectors over itself.** Memory that is overwritten as a whole leaves nothing unknown behind.
    The engine lost every function of such contracts. The correction showed that writes by calls, `MSTORE8`, and stores
    to unknown addresses had never been noted; they were hidden by the first fault.
  - **The size of an element is the step between rounds.** Vyper multiplies a counter that the engine knows, so there is
    no product to see. Three rounds with the same step tell it, two can be constant indexes.
  - **A struct behind an offset has an offset inside.** Any other struct has a constant size and lies in place. Without
    this, a list in a list became a list of structs with one member.
  - **0.5 joins checks with `OR`** and jumps once. `x | x` leads to the same operands twice, so each pair is looked at once.
    A program of 90 such pairs takes forever without that.
  - An array of more than 12 elements was cut off with the loop that checks it, and reported as if it were complete, or
    filled up with `uint256`. No random contract had such an array; a planted mistake that no test noticed showed it.
- **`x < 100` is no doubt in Vyper.** That rule exists for the enums of solc. Vyper has no `Panic`.
- Open: `Bytes[1]` next to a list with one element, and most lists in lists (`?`)
- Retry of: 2026-12-26-enums-by-how-the-code-halts
- Killed by: -
- Worth retrying: joining what is known about the elements behind different offsets, for lists in lists
- Evidence: `crates/evm-re/tests/parameter_types.rs`, `tests/fixtures/parameters/list_probe.vy`, `decimal_probe.vy`

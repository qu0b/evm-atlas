# A check says something about one copy of a word, not about where the word comes from

- **Area:** `emit/vyper.rs` (types of results and storage variables in code from Vyper)
- **What happened:** `x >> 127 == 0`, or the call fails: from that, the rules concluded that the argument `x` is an
  `int128`. But `convert(x, int128)` of a `uint256` compiles to the same check. So `self.a = x` in the same function
  declared `a` as `int128`, and `convert(block.timestamp, int128)`, whose check was ignored because its word is no
  input, was declared as `uint256`. The scores against real ABIs hardly showed either: 9 of 5,623 declared results on
  dev were wrong. A contract written for it had 8 to 11 wrong types in every release from 0.2.4 to 0.5.0b1.
- **What the code does show:** Vyper's older code generator keeps variables in memory and loads a copy for each use.
  The copy that is on top of the stack when the check can fail is the one that is used behind it, so only that copy
  gets the type. If nothing uses it, the check was one of the argument itself. That is how releases before 0.3.0 check
  arguments, which they load again for each use. "Nothing uses it" is not "it is dropped": 0.2.4 leaves the copy on
  the stack if the argument has a default value, and `convert(x, uint8) + 1` drops it after the sum. The first
  version of this fix looked for the `POP` and made 14 mapping keys of dev contracts wrong.
- **A sum is not always 256 bits wide if no check follows.** The compiler leaves the check out for the counter of a
  loop, in every release. That is a sum of itself and a literal. It is 256 bits wide if the check for that is there
  (`a + b < a`, `a - b > a`, `a < b` before `a - b`, `a * b / a == b`), or if it starts with such a word. To ask for
  this of every sum was too much: it lost 1 % of all results, mostly `nonces(address)` with `unsafe_add(nonce, 1)`.
- **What it does not show:** Venom keeps variables on the stack, so one word is the variable as well as what it was
  converted to. `f(a: uint256)` with `self.late = a; self.cut = convert(a, uint128)` can compile to the same code as
  with `a: uint128`. There, whatever is compared with a limit has no known type. The one exception is `x >> n` for an
  argument or an answer, where its own check is by far the more common source of the same code. A dispatcher that
  only the older generator writes decides which rule applies, so a new one gets the careful rule.
- **How to apply:** before a rule turns a check into a type, compile a function that uses the word both as it is and
  converted, in both orders and with an operation behind the conversion. Look at which copy the check consumed, and
  at what happens to the others. Compare variables and mapping keys of real contracts, not only results.

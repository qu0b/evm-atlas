# 2026-12-26: "Same" for a function that writes can mean that both versions refused

- Tried: judge emitted function bodies that write storage and emit events with `behavior-eval`, which already
  compared results, events, and changed slots.
- Problem: most functions that write refuse a stranger. If every call is refused with the same text, the two versions
  are the same, and nothing that the body writes was ever compared. The report did not tell this from a real match.
- What helped: count bodies that can write on their own, and call them `unseen` until a call shows an event or a
  changed slot. Ether that comes with the call is neither. Whether a body can write is read from the syntax tree of
  the skeleton. solc warns about functions that could be `view`, which is an independent check of this rule.
- Tracing why bodies stayed unseen showed three general gaps in how calls are steered:
  - Legacy solc compiles `require(isOpen)` to a branch on the value itself, and older releases do so for `count != 0`.
    There is no comparison, so tracing comparisons does not show the condition. A branch on a plain value counts as
    a comparison with zero now. Idiom: `corpus/idioms/control-flow/branch-on-a-plain-value.toml`.
  - An owner that is zero and packed behind a flag. The tracer follows `DIV 256**k` and `SHR 8*k` behind an
    `SLOAD`, so a zero is replaced where the code took it from.
  - Two checks that share their code, such as `isAdmin(msg.sender)` and `isAdmin(newAdmin)`. Each program counter was
    steered once, so the second check was never met. Now each time in a call counts, up to four.
- Yield on 120 dev contracts at the same block: 5 of 111 writing bodies were `unseen` before the search was changed,
  2 after, and none was lost. The two are a function that wants another contract to answer with its own address, and
  one behind four conditions, for which 8 rounds are too few.
- A wrong turn: in between, a function that had been seen writing was `unseen`. I took it for a loss caused by the new
  search. It writes if `block.number % 88 < 40`, and each run takes a recent block. Repeat a run with `--block` before
  comparing two versions of the score.
- Another wrong turn, of the score: on real calls, 7 bodies were `wrong`, all of them in one block before Byzantium. Even
  `return slot_1;` failed there. The code that puts the skeleton in place uses `RETURNDATACOPY`, which old blocks do not
  have. Such calls are refused with a reason now. If a trivial body is wrong, suspect the harness first.
- Trap: a control that emits skeletons without names shows no writing body at all, because functions without a known
  signature declare no parameters. It agreed everywhere and showed nothing.
- Evidence: `py/evm_atlas/behavior_truth.py`, `py/evm_atlas/steering.py`, and their tests

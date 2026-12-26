# 2026-12-26: "Same" for a function that writes can mean that both versions refused

- Tried: judge emitted function bodies that write storage and emit events with `behavior-eval`, which already
  compared results, events, and changed slots.
- Problem: most functions that write refuse a stranger. If every call is refused with the same text, the two versions
  are the same, and nothing that the body writes was ever compared. The report did not tell this from a real match.
- What helped: count bodies that can write on their own, and call them `unseen` until a call shows an event or a
  changed slot. Ether that comes with the call is neither. Whether a body can write is read from the syntax tree of
  the skeleton. solc warns about functions that could be `view`, which is an independent check of this rule.
- Tracing why bodies stayed unseen showed three general gaps in how calls are steered:
  - `require(isOpen)` and `x != 0` compile to a branch on the value itself. There is no comparison, so tracing
    comparisons does not show the condition. A branch on a plain value counts as a comparison with zero now.
  - An owner that is zero and packed behind a flag. The tracer follows `DIV 256**k` and `SHR 8*k` behind an
    `SLOAD`, so a zero is replaced where the code took it from.
  - Two checks that share their code, such as `isAdmin(msg.sender)` and `isAdmin(newAdmin)`. Each program counter was
    steered once, so the second check was never met. Now each time in a call counts, up to four.
- What did not help: the second and third change without the first. More places used up the rounds, and one function
  that had been seen writing was lost. Read the traced rounds, not only the bodies, before changing the search.
- What stays unseen: functions that ask another contract for an answer that depends on their own address.
- Trap: a control that emits skeletons without names shows no writing body at all, because functions without a known
  signature declare no parameters. It agreed everywhere and showed nothing.
- Evidence: `py/evm_atlas/behavior_truth.py`, `py/evm_atlas/steering.py`, and their tests

# 2026-12-27: The caller also chooses where the data stands

- Tried: judging function bodies with calls whose lengths, storage, answers, and callers are steered to what the original
  code compares. All of these calls had their texts and lists where an encoder puts them, right behind the head.
- Scope: 108 generated functions with a condition on the place of a text or list (four releases of solc), 15 conditions
  written by hand (nine of them by the agent that had found such bodies, before this change), four builds each.
- **Yield: the scorer had the same blind spot as the bodies that it judged.** `if (a.offset != 0x44) owner = msg.sender;`
  writes nothing in any usual call, so a body without it was `same`. Each function ran against its twin without the condition:

  | noticed | before | now | false alarms now |
  | --- | --- | --- | --- |
  | generated | 49 of 108 | 107 of 108 | 0 of 55 |
  | written by hand | 0 of 60 with usual calls | 52 of 60 | 0 of 60 |

  The 49 are conditions that usual calls meet already, such as `require(offset > 96)`. The one that is left in the first row
  got a rule of its own afterwards (ones for all numbers), which only its test has shown to work. The 8 are two forms: a sum of two
  places, and bytes that belong to no value.
- Why it is a wrong body and not a malformed call: the ABI specification says that solc's decoder does not enforce strict mode.
  The arguments are the same to everybody who reads them, and the emitted Solidity takes such calls as well.
- What helped:
  - One encoder that can put any value at any offset, and one reader that finds out which offsets were chosen. Writing
    what was read gives the same bytes, and a test demands that for random nested types. It found two faults of mine.
  - Four ways without looking at the code: further behind, in front, where the first one is, in the head.
  - The numbers that the code compares, for exact places. It sees the offset, the place of the length, or that of the data.
  - An exact match before a guess. Any number can be a sum with a length in it, and such guesses had filled all 24 places.
- Found by the way: six long calls in one transaction ended the whole run (`int too big to convert`), because the
  code that makes them kept places in two bytes. A length compared with 24,576 is enough, one compared with 11,000 is not.
- Traps:
  - Data in the head takes its length from another argument. If that is a large number in each made-up call, nothing valid is there.
  - A value that is moved can push the others away. They stay where they are if there is room.
- Rule: list everything that a caller chooses, and vary each: selector, values, unused bits, lengths, places, what lies behind,
  ether, sender, and what others answer. Lengths were on the list for a day before somebody asked about places.
- Tried and dropped: moving a text by the difference to a number, for sums of two places. It noticed none of them.
- Still unseen besides the 8: what code does with unused bits only at one value of them (since then, see
  2026-12-27-bits-that-a-type-does-not-have).
- Evidence: `py/evm_atlas/arguments.py`, `py/evm_atlas/abi_calls.py`, `py/evm_atlas/steering.py`, `py/tests/test_moved.py`,
  `corpus/idioms/abi/place-of-a-text-in-the-calldata.toml`

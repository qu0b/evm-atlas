# 2026-12-30: Writes that a walk does not see leave the old word behind

- Tried: random Vyper functions that fill, copy, and overwrite structs and arrays in memory, and return one of them. Their
  results against the ABI, for the walk that types the results of Vyper (`emit/vyper.rs`).
- Scope: 371 contracts from nine compilers (0.2.8 to 0.4.3, and Venom), 2,226 functions, 6,916 returned words. The walk ran
  with limits of 40,000 and 1,200,000 instructions, so that they decide little.
- Yield: 31 wrong words in 18 functions of a walk that is right for nearly every contract of dev. The ignored writes:
  - **A loop writes back the variables of a caller.** Up to 0.2.16, an internal function uses the memory of its caller, who
    puts more than 320 bytes of variables on the stack and gets them back in a loop. The walk joins the iterations after
    twelve, and then it does not know where they write. It goes on with the words of the function that was called.
  - **`empty(..)` is a copy from behind the calldata** (`CALLDATACOPY(to, CALLDATASIZE, n)`). Its source is not known, so the
    whole write was ignored, though it says exactly which words are gone.
- What repairs it, each part added to the one before (right / wrong words, today: 4,469 / 31):
  - Follow a loop of up to three blocks exactly while literals decide each branch, as the EVM does: 4,509 / 19.
  - Forget what a copy from an unknown place replaces: 4,439 / 9, all nine of 0.2.8 and 0.2.16.
  - Before 0.3.0, forget all that a write to an unknown address may replace: 4,408 / 0.
  - Then words may be copied within memory, which no one could trust before: **4,982 / 0**.
- What did not work:
  - **One part alone.** Copying memory without the rest adds wrong types, because it spreads old words. Forgetting without
    the loops makes `future_A()` of two pools an `address`: the only word left for the target of a call is one that
    belongs somewhere else. Each looked like a fault of that rule and was the same loop.
  - Following every loop exactly. Those of 255 rounds in old pools use up the limits, and 28 results of 75 contracts of dev
    were lost.
  - Forgetting around unknown addresses in every release. It lost 43 results of 187 contracts of dev, and none of the
    random programs from 0.3.1 on needs it: functions no longer share memory, and each index is checked.
- Why no score had shown it: real contracts rarely return such a value, and 584 contracts of dev have no newly wrong type
  with the copies alone. One of 468 in the holdout has. That is one number, and nobody may look behind it. So the
  question was what the rule assumes, here that memory holds what was last written, and a generator for that gave 18
  examples in 40 minutes that everybody may read. **They explain faults that are in the engine today, not that number:**
  the type in the holdout is wrong with all of the repair as well. Its cause is another one, and open.
- And the gate could not show it, because no generated contract had a struct or an array as a local variable. Five have now.
- Retry of: no
- Killed by: -
- Worth retrying: no. The same question for solc's memory was asked on 2027-01-01, and it does not arise there. 638 random
  contracts from 25 releases (0.4.16 to 0.8.39, 79 of them with via-IR) return values out of structs and arrays that they
  fill, overwrite, choose at run time, or get from calls: 3,774 functions, 0 wrong types. That zero alone proves nothing,
  because six planted ways to miss a write (an unknown place, an unknown length, the answer of a call, and so on) gave no
  wrong type on 492 of them either. In Solidity a place in memory keeps one type for life, and solc cleans a value again
  each time it loads one, so an old word has the same type as the new one. Old Vyper has neither: its functions share
  memory, and nothing is cleaned.
- Evidence: `test_structs_and_arrays_are_overwritten_in_memory` names each form, and `corpus/generated` has the contracts.

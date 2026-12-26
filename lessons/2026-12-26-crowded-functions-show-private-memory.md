# 2026-12-26: Generating contracts whose variables do not fit on the stack

- Tried: making solc write the idiom `scratch-pointer-in-spilled-memory`, which 900 random small programs had
  not shown. Functions now get 12 to 24 variables that are all alive at the same time, and all inline assembly
  in such contracts is marked `memory-safe` (`generate-catalog --rare-settings`).
- Scope: 98 small contracts and a catalog of 60, solc 0.8.17 to 0.8.34, scored with the engine before and after
  the fix for this idiom.
- Yield:
  - 64 of the 98 have memory in front of the heap. In some, solc keeps a 0 there and uses it as the address of
    scratch memory. That is the idiom.
  - Before the fix, errors are missed in 9 of the 98, and recall of errors on the catalog is .910. After it, both
    are complete, with no false error.
  - The same catalog shows two ways to hash a mapping key that the engine does not know, both on every compiler
    tried: keys of 64, 96, ... bytes, and constant string keys of a mapping in a struct at `keccak256("...")`. They
    have entries in `corpus/idioms/storage/`. No scored miss on 2,602 dev contracts comes from either, so they are not urgent.
- Killed by: -
- Worth retrying: yes, with a new seed after each change to how memory is tracked.
- Traps:
  - My first test of the second one had a slot that begins with a zero byte. It said "never found in a namespaced
    struct", and the engine found the reproduction that I wrote for it. Only 1 in 256 of the usual slots fail; it is
    the plain hashes that always do. Vary each property of a failing case before naming its cause.
  - The rule I had written down for the idiom, "the heap begins at the first constant stored at 0x40", was wrong
    for contracts without functions. The author of the engine code found it with a program of ten lines, while all
    scores were the same with and without it. The entry is corrected.
  - One block of assembly that is not marked `memory-safe` is enough for solc to keep nothing in memory. The
    program is then rejected as "stack too deep", so without the mark nothing would have shown up.
  - Marked assembly must keep the promise. An error with several arguments that starts at 0 or 0x1c would overwrite
    these variables, so crowded contracts build it on the heap.
  - solc does not move variables of functions that call themselves.
  - Without care, an engine is blamed for a chance of 1 in 256: the hash of an ordinary namespace ended with a zero byte
    and could not be told from an ERC-7201 slot. The truth now counts it as one.

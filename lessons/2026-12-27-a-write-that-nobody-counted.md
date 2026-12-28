# 2026-12-27: a write that nobody counted

- Tried: make the report say when an `SSTORE` can write to a slot that the analysis does not know (#352). Before,
  `sstore(xor(k, 7), v)` with a `k` from the caller left no trace, and `owner` was reported as `read`.
- Scope: 392 builds of 25 programs (solc 0.4.26 to 0.8.28, legacy and via-IR), 6,000 random programs in an interpreter,
  4,479 dev and 4,739 blind contracts (totals only).
- Yield: `unresolved_storage_writes`. No run of a random program writes a slot that is only `read` unless it is above zero.
  No other finding changes because of it.
- Killed by: -
- Worth retrying: yes, to count fewer honest contracts (see below).

**Counting unknown slots was not enough.** Four more ways to hide a write had a slot that looked known:

1. `keccak256(slot) + k` without a check of `k` was an element of the list. With a large `k` it is any slot. The optimizer
   turns the hash into a literal, and then the same source was counted: 9 of 16 builds, the other 7 were silent.
2. `keccak256(slot) + constant` was an element for every constant, also for the one that leads to slot 0. The sum with a
   large constant is a constant now, so the report names that slot.
3. `slot + (k & 0xff)` for an array of 4 is an index with a bound, but the bound is larger than the array.
4. Behind a jump that nobody can follow, a block can be entered with any stack. So the slots that were seen there do not
   count, only what the block itself pushes. Code that cannot run is not counted at all.

**What it costs in clarity:** 1,016 of 4,479 dev contracts (23 %) have such a write, 1,062 of 4,739 blind ones (22 %).
Without the rule for unchecked indexes it is 628 on dev (14 %). `list.push(v)` is one cause: its slot is
`keccak256(slot) + length`, and nothing in the code bounds a stored length. For a list of strings, up to five writes of one
`push` inherit that. **How much of the total this explains is not known.** Sorted by how the block of the write computes the
slot, in a third of the dev set (1,802 writes in 347 of 1,495 contracts), 22 % are a hash plus a loaded word, and 62 % take
the slot from an earlier block. That loops over strings lose the slot when several variables share them was a wrong guess:
nothing is counted in 32 legacy builds of such programs.

**Not covered then:** an index that is too large within a struct at a hashed slot (ERC-7201), and arrays in place that
overlap, which were taken for the members of structs in one array. Both are counted since
`2026-12-27-a-distance-needs-a-limit`.

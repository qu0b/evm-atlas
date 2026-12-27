# 2026-12-27: who can store a length

- Tried: make `unresolved_storage_writes` (#352) right for lists. `k < list.length` counted as a bound even if a contract
  lets anybody set the length, and an honest `list.push(v)` was counted because nothing bounds a stored length.
- Scope: 75 builds of 15 programs (solc 0.5.17 to 0.8.28, legacy and via-IR), random contracts that are called several times
  in an interpreter, dev and blind before and after.
- Yield: six ways to choose a length are counted in every build, and each of them was silent in at least one build before.
  About a quarter of the dev contracts that had a count have none now (the numbers for dev and blind are in #352).
- Killed by: -
- Worth retrying: yes, see the end.

**Assume it, and then check who could break it.** "Every number that bounds an index is below 2^96" cannot be read from one
place in the code. But it is easy to check as an invariant: explore the contract with the assumption, and look at every value
that is stored where such a number lies. If each of them is small as long as the numbers before were, the first large one can
never appear. If one is not, the contract is explored once more without the assumption, and only the count comes from there.

**What a small value is:** a constant, a number with a bound of its own, the old length and a small constant, or one less than
an old length that is not zero. The last one is the whole difference between `list.pop()` and the `list.length--` of old
contracts, and it needs the loaded word to be known on the stack until it is stored. Everything else that is computed from it
is unknown, as before.

**Holes in my own rule, found by asking what each step takes for granted:**

1. A check of the length says nothing about the length that is loaded again later, if a store or a call lies in between. solc
   up to 0.5 does load it twice, so the check has to count until then.
2. A check that `length + 1` is not zero always passes. Only a check of the loaded word itself counts.
3. `length * 2^20` is a distance within the list, and the same factor twelve times leads anywhere.
4. An index with an assumed bound can become the slot of a list: `keccak256(7 + k)` is the first element of any list if `k` is
   not small. So an address keeps which number it relies on, and hashing it is a use of that number.

Only a write needs that. The first version also recorded addresses that are only read, and then more contracts are explored a
second time: 30 % more CPU time on 392 dev contracts, 16 % without them.

**Random contracts need expectations in both directions.** Each statement of the generator is honest or not by construction.
Contracts of honest statements must have no count, and no call may write a slot that is only `read` unless there is one. The
first direction found that a list whose hash the optimizer had computed was taken for an element of any mapping.

**Not covered:** a constructor can store any length, and the runtime code does not show that. Members of structs in a list, or
in a list in a mapping, are not told apart, so a store to one of them counts as a store to the length of a list next to it.
Loops over the words of a list or a text are still counted in via-IR builds.

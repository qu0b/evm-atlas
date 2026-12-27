# 2026-12-27: a distance needs a limit

- Tried: attack `unresolved_storage_writes` (#352), which promises that a slot reported as `read` is not written as long
  as it is zero. A review found the first hole, and a generator that aims at slots found two more.
- Scope: 6,000 random programs in an interpreter, 6 compiled programs in 5 builds each (solc 0.4.26 to 0.8.28), 20,000
  random chains of operations on indexes against every value they can have, dev and blind before and after.
- Yield: three holes closed, and one found that is still open (see the end).
- Killed by: -
- Worth retrying: the open one, with values that know where they were loaded.

**What is behind a hash belongs to a variable only if it is near.** Three rules said "this is an element of that variable"
without asking how far away it is:

1. `keccak256(k . slot) + literal` was the member of a struct for every literal. Whoever writes the contract picks a key,
   and then the literal that leads from its element to `owner`. A real distance is short. The limit is 2^128: Vyper's
   gauges have arrays of 10^30 words, and a hash that is this close to a chosen slot takes 2^128 attempts to find.
2. An index into an array at a hashed slot (ERC-7201) lost its bound. `a[k & 0xff]` of 4 elements reached the variable
   behind the array, and nothing said so. At numbered slots the bound was kept.
3. Arrays that overlap were taken for the members of structs in one array, `s[i].a` and `s[i].b`, and excused. Whether they
   are is arithmetic: `first + i * size` never meets `other + j * size` unless the distance of the two is a multiple of
   `size`. So a range knows the size of its steps now.

**The test demanded the third mistake.** It had an index without a factor, `5 + (k & 7)` and `9 + (k & 7)`, called these
members of structs, and expected no count. With `k = 4` the first one is slot 9. I had written that test from the rule and
not from a program that somebody could compile.

**Aim the random programs.** 66,000 of them had passed. They added small numbers to hashes, and by chance no sum of a hash
and a literal is a small slot. The generator now computes the literal as `target - hash(key)` for a key that the runs use,
and the first failure came with the seventh program.

**Then real contracts showed a false alarm of my own.** The first version counted 83 more writes in 35 of 4,479 dev
contracts. 67 of the 82 arrays behind them are ordinary lists: the optimizer writes `keccak256(8)` as a literal, so
`list[k]` looks like an array in place and `list[1]` like a variable in it. The report shows both as the list at slot 8, so
they are not compared any more. The random programs cannot find that, because they only complain about silence.

**Still open, confirmed in 10 of 10 builds:** `k < list.length` is taken for a bound, although a contract may let anybody set
the length, by `list.length--` without a check (solc up to 0.5, the "Alien Codex" bug) or by assembly. Then `list[k] = v`
reaches every slot, and nothing is counted. An honest `list.push(v)` is counted. So for lists the number says the opposite of
what it should. The fix needs to know where a value was loaded, so that every write to the length can be checked: a sum of
the old length and a small number, or a difference behind a check for zero. A constructor can store any length as well, and
the runtime code does not show that.

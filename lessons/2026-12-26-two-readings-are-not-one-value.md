# Two readings by one instruction are not one value

**Context:** `proxy/forward.rs` names an unknown value after the instruction that produced it. That is
needed for memory: `(p + n) - p` has to be `n` again, although `p` is unknown.

**What went wrong:** the same rule decided branches. A fallback that reads a balance with a helper, calls
something, and reads it again has `after - before` equal to zero in the walk, so `require(after != before)`
always failed, and the proxy behind it was not reported. No catalog showed it: none of 17,104 contracts
changes with the fix.

**What to do instead:**

- Let unknown values cancel in addresses only. A value that is known just because they cancel must not
  decide a branch.
- Compare a symbolic walk with an interpreter on random programs. Mutation testing had shown that 66 of
  279 planted faults went unnoticed although 138 compiled runtimes were tested, because compilers use few
  of the ways to fill memory.
- Make the inputs of such a test systematic. With random calldata, single bytes were equal by chance, and
  rare branches were not taken. Distinct bytes and every combination of length, ether, and flag removed
  all such false alarms with fewer calls.

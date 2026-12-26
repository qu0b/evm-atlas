# 2026-12-26: One source proves more contracts than the one it was submitted for

- Area: verification, progress
- Yield: `verify-submission --siblings-out DIR` finds the other contracts that a submission proves.

A codehash covers the immutables and the digest of the source. So contracts that a factory creates
from one source have a codehash each, and a submission for one of them says nothing about the rest.

**Measured:** 1,756 random mainnet blocks created 397 different codes of more than 45 bytes (which
leaves out minimal proxies). The development catalog has 9 of them. With only the `codehash` in a
submission replaced, its sources prove 12 more at T1: 5 pools of one Uniswap V3 source, the others with
another source digest. 4 more have the same instructions, but their metadata names another compiler. As a
control, one byte outside of the long constants was flipped in each of the 16, and none was proven.

The share grows with the number of known sources, and catalogs that are drawn from Sourcify hide it,
because every contract in them has a source of its own.

**What was done:** the option compiles once, compares the result with every bytecode of the same length
in `--db`, and writes a submission for each match. The promoter is unchanged: it compiles and compares
each of them again, so nobody has to trust the search.

**A shortcut for one contract was wrong for many.** The verifier compiles a second time, to learn which
bytes are digests of embedded contracts, only if the target cannot be proven otherwise. The first version
of the search reused that result. So a factory that matched at once hid every other build of it whose
child had another comment, without a word. Asked about each code on its own, the verifier proved them.
Now the search compiles again if a stored code needs it. When a result is used for more than the question
it was computed for, look for steps that were left out because that question did not need them.

**What is left:** each of these submissions has a copy of all sources, so a million pools would need a
million copies. `--siblings-limit` keeps that from happening by accident. A record that names a bundle
and a codehash separately would solve it, but that is a change of the format.

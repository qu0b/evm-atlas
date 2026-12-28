# 2026-12-28: a decoder that checks does not check everything

**Context:** parameter types (`ir/params.rs`), read from how the code decodes the calldata. ABI coder v2 of solc rejects
values that are not of their type. So a value without a check was said to use all of its bits.

**What was wrong:** an external function that passes an `address[] calldata` on to an internal one copies the list to
memory. Without via-IR, solc does so with one `CALLDATACOPY` and checks no element, whatever the ABI coder is. All ten
builds of a new probe with solc 0.8.0 to 0.8.39 and without via-IR had `uint256[]` for `address[]`, `uint16[]`, and
`bytes4[]`.

**Why it had gone unnoticed:** on dev, five functions in about 55,000 with parameters show it. In a precision of .993 that
looks like noise. The compiled probes had lists only in `public` functions, which get them in memory, and the random
contracts read each list in the function that receives it.

**What to do with a rare error:** read one case before calling it noise. The listing of one function named the
instruction, and a contract of 50 lines showed that the rule fails for every release. One of the five was written down in
`2026-12-26-an-average-hides-a-compiler.md` as "the cause is not known".

**Random contracts showed the rest:** 153 of them that pass lists on had 34 wrong parameter lists of 686, and 2 of 679
with the first fix. One of the two was a list of enums, for which a second rule asked whether the decoder checks. The
other is left: `AND 0xff` before a write to a packed slot is the same for an `int8` as for a `uint8`.

**Which coder it is had been a vote,** too: more words checked than only cleaned. A source checks and cleans as well. Three
functions with `require((z = uint160(y)) == y)`, compiled with ABI coder v1, turned `setOwner(address)` and
`setFee(uint24)` next to them into `uint256`, and the casts into `address` (found in the audit of this change).

**The rules now:**
- Only ABI coder v2 compares the size of the calldata with a sign (`SLT`): all 198 builds since solc 0.4.19 do, and none of
  174 with v1. It rejects values since 0.5.8. Where the metadata does not tell whether the release is older, the vote stays.
- What is loaded from a list in memory is judged by its uses, whatever the coder is.
- A list that is only encoded, for a call or an event, is copied without a check only if its elements use all bits. The free
  memory pointer tells it from a list in memory: solc moves the pointer before it fills a list, and encodes data where it
  points to.

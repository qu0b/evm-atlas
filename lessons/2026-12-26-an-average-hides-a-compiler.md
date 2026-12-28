# An average hides a compiler

**Context:** parameter types (`ir/params.rs`), read from how the code decodes the calldata. They were right in .993 of all
cases, on the dev catalog and on the blind holdout.

**What was wrong:** split by compiler release, nearly all errors about types narrower than a word came from three places.

| wrong narrow types | dev before | dev after | blind before | blind after |
|---|---|---|---|---|
| solc up to 0.4.6 | 329 of 759 | 2 | 337 of 730 | 0 |
| solc 0.4.7 to 0.5 (on dev, all from assembly that reads the calldata) | 30 | 0 | 17 | 0 |
| Solar | 7 of 63 | 0 | 6 of 88 | 0 |

- **"What is used as it is uses all bits" is a habit of a compiler, not a fact.** solc cleans arguments when it loads them
  since 0.4.7. Before, it cleans them only where the unused bits matter. So a sum, a stored key of a getter, or a logged
  topic shows nothing there. The same release is the first one with metadata, and `REVERT` and `INVALID` came with
  0.4.10, so the code itself shows how old it is.
- **Uses of a word belong to the instruction that has loaded it.** The `note` modifier of MakerDAO logs
  `calldataload(4)` as a whole, whatever the type is. The decoder loads each parameter first, and only that load counts.
  This holds for solc only: Vyper and Solar load a parameter wherever the source uses it.
- **Solar checks a `bool` with `x > 1`,** which is also how a source limits a number. It is a check where it is one condition
  with the size of the calldata, or where the code cuts the value off at the same limit afterwards.

**What it costs:** 277 wide types on dev and 155 on blind of solc up to 0.4.6 are `?` now. They had been right, but by luck: the same
code comes from a narrow type.

**What did not work:**
- Looking for newer instructions with a linear sweep. 20 of 169 old contracts have such a byte in the data behind the
  code. Only instructions that ran count.
- Counting a memory word as what was stored there after a call wrote its result over it. With `ecrecover(hash, ..)`, the
  hash became an `address`. My first repair only forgot the word, and then it could be taken for an element of a list
  that had been copied to memory in front of it. A small program shows this, no contract of dev did.
- Scoring single values alone, which leaves out all functions with lists and structs. Scored as whole parameter lists, one
  `address[]` of dev became a `uint256[]` that had been unknown before (solc 0.6, 0x53836f417e). The cause was found two
  days later: `2026-12-28-a-decoder-that-checks-does-not-check-everything.md`.
- The first test programs imitated Vyper with one-byte labels, which it never writes (0 of 594 contracts of dev).

**Still wrong:** an index of a narrow type in solc up to 0.3.0 (it is compared with the length uncleaned), a word that
only assembly reads in solc 0.4 without a check of the size, and `require(n <= 255)` without a message as the first
statement of a function compiled by Solar.

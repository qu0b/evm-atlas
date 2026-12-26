# An unreadable version is not an old one

**Context:** the return types of a skeleton depend on the version of solc in the metadata. Up to 0.8.1 the
code that encodes a result always cleans it, so a value without a cleanup is a whole word. Later versions may
drop the cleanup, and then the code shows nothing.

**What went wrong:** the version was split at its dots, and every part that is not a number counted as zero.
Releases store three bytes, and those worked. Builds that are no release store a text:
`0.8.28-nightly.2024.10.8+commit.fde19a5b` became 0.8.0, and a version that could not be read at all became
0.0.0. Both mean "old, so trust the encoder". The official nightly build of 0.8.28 with `--via-ir` gave nine
wrong types for one test contract, such as `uint256` for a `bool`.

**Rules:**
- A default for "could not read this" must be the answer that claims least. Zero is a version like any other.
- Three cases are different: no version key (solc before 0.5.9), a version that can be read, and one that
  cannot.
- A build before a release has its number but not always its behavior. `0.8.0-nightly` may still use the old
  ABI coder.
- `binaries.soliditylang.org/bin/list.json` lists the nightly builds with their hashes. They run in Node, so
  the format of their metadata does not have to be guessed.

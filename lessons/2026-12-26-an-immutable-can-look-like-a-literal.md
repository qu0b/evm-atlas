# An immutable can look like a literal

**Symptom.** 38 of 4,243 dev contracts declare the two fallback variables of OpenZeppelin's `EIP712` for long names. We
missed 69 of these 74 variables, and `main` missed 30.

**Cause.** An immutable must not decide a branch, because its value belongs to the deployment and not to the source. We
recognized it by the zero byte in front of its `PUSH32`, since solc writes shorter numbers with fewer bytes. A hash or a
short text fills all 32 bytes. So `shortName != 0xff` was taken for decided, and the other side was never reported. In 5
of 14 builds of a small contract, an event was missing for the same reason.

**What holds.** Compilers compute with literals themselves. A condition that is left in the code and depends on a
`PUSH32` is therefore hardly ever about a literal, so it decides no branch now. Shorter literals still do.

**The exception.** Masks and negative numbers need 32 bytes as well. The first version treated them like immutables, and
then `i - 1` with a known `i` was open, too. A Vyper contract whose search returns -1 for "not found" got reads of
`relays[-1]`. All of them begin with a `0xff` byte, which no text does, and one hash in 256.

**For the next one.** Three earlier notes had seen these variables and called them right to miss, "because this
deployment never reads them". Nobody compared that with our own rule for immutables. When a miss is explained, check the
explanation against what the engine promises elsewhere, and count how many misses share it.

# 2026-12-30: A precompile is a contract whose answer is known

- Tried: writing `ecrecover(hash, v, r, s)` in the bodies of functions, which until now stopped at every call of the contract at address 1.
- Scope: `crates/evm-re/src/emit/follow.rs`, `bodies.rs`.
- Yield: functions that only look at a signature have the body of the source, in six builds from solc 0.4.26 to 0.8.28 via-IR.
- Retry of: no
- Worth retrying: `sha256` and `ripemd160` in the same way, as hashes of packed data; their word is always there.
- Evidence: `tests/signers.rs`; 122 calls with right and wrong signatures in go-ethereum's `evm`, all equal.

For another contract, a body has to refuse an answer that is too short. This one answers nothing if the signature is wrong, and no code looks at that: solc clears the word for the answer first, so the word is the account or zero. Two things have to be checked for that to be `ecrecover(..)`:

- **The word for the answer is zero before the call.** Otherwise a wrong signature gives back what was there.
- **`v` is no more than a byte.** The contract looks at the whole word and knows only 27 and 28, but Solidity's `ecrecover` takes a `uint8`. With `v = 256 + 27`, the contract says nothing, and a body with `uint8(v)` would name the signer.

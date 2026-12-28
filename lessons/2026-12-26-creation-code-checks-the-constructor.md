# 2026-12-26: the code that created a contract checks its constructor

- Tried: `verify-submission --creation-bytecode`, which compiles the creation code of the submitted sources and compares it with the code that created the contract (store-cli).
- Scope: 1,118 verified mainnet contracts of the dev set, 992 of solc and 126 of Vyper. The runtime code of all of them matches the published sources. The creation code is the input of the transaction, or what a factory gave to `CREATE` or `CREATE2`.
- Yield: 1,093 match, and among them are all for which Sourcify has a match of the creation code. 25 do not, and all of them were read:
  - 6 Vyper tokens, all T0 ("exact"): the constructor that ran stores a fixed address in a variable that every transfer calls (`feeWallet`, `selfie`). The published source has the variable and the call, but not that line, so a reader takes the call for dead code.
  - 13 have other constants in the constructor than the source: name, symbol, supply, dates, or addresses. One source makes the sender the owner, and the code that ran used a fixed address.
  - 2 have a different constructor: the published one is empty and the real one stores an owner, or a library has another version.
  - 2 were created by code that only copies other code, so the constructor in the source never ran.
  - 2 were compiled with another `evmVersion` than the published one, which only the constructor shows.
- What may differ: arguments follow the code. Immutables are zero in it, because the constructor writes them into what it returns. A digest of the source counts only if it changes with the white space of the source. Vyper has one since 0.4.1, in a list at the end of the creation code, whose length includes its own two bytes.
- What it confirms besides the constructor: Vyper's digest covers all files that the contract uses, so since 0.4.1 a matching creation code also confirms names and comments. A second compilation of the same source with other line ends tells whether the end of the code is such a digest, because it can also be a constant.
- Two mistakes of mine: a contract can be created by the constructor of another one, so the input of a creation transaction is not always the creation code of the address (28 of 2,682). And from the T0 cases I first concluded that somebody had published the source of another token. The names were the same; only a comparison of the instructions showed the additional line.
- Retry of: 2026-12-26-an-exact-match-says-nothing-about-the-constructor.md
- Killed by: nothing. The result belongs to an address, so it is not in the records of `dataset promote`, which belong to a `codehash`.
- Worth retrying: yes, for the rest of the dev set, and for contracts that a factory created: only a tracing node returns their creation code. Whether the arguments make sense for the constructor is not checked.
- Evidence: `crates/evm-store/src/verify/creation_tests.rs`, with the outputs of six compilers.

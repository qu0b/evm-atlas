# Solar is not an old solc

**Context:** types that `emit/` reads from code that Solar 0.3.1 compiled.

- **Missing information is no version.** Solar writes `ipfs` and `solar` into the metadata, and no `solc`.
  That was read as "solc before 0.5.9, whose encoder always cleans", so a word without a mask was declared
  `uint256`. Only the keys that those versions really wrote (`bzzr0`, `experimental`) count as old now.
- **The same bytes mean different things.** solc keeps the unused bytes of a slot when it writes a narrow
  variable, so a write that clears them is that of a wider one. Solar clears them if the variable is alone in
  its slot. solc compares an argument with its cleaned value; Solar asks whether it is above the largest one.
  `lt(0, x)` is how Solar loads a `bool`, and `x > 0` for solc.
- **Rejected:** using `lt(0, x)` as a sign of a `bool` for every compiler. No score of 502 real solc
  contracts moved, but a `mapping(address => uint8)` that is only compared with zero became one of `bool` in
  unoptimized builds. A table of small contracts, one row per meaning and one column per compiler, showed it.
- **Rejected:** counting a mask that comes long before the encoder, because Solar cleans where it loads. It
  gave 10 more return types on 404 contracts, and 5 of them were wrong.
- **What cannot be told apart:** `uint256(uint64(x))` and `uint64(x)` are the same code in Solar.

# 2026-12-26: the same bytes have the same hash

- Tried: bodies for functions that hash data of any known size, put a word together from pieces, extend a
  sign, or divide by something that may be zero:
  `return _load(uint256(keccak256(abi.encode((uint256(uint160(arg0)) << 96) | 949646817))));`.
- Scope: `crates/evm-re/src/emit/bodies.rs`, `follow.rs`; dev and blind holdout, 9 builds from solc
  0.5.17 to 0.8.28.
- Where to look came from counting. Hashes of anything but one or two words were "some word", a new one
  each time. So two runs of the same call never agreed, and the function was given up long before
  anybody asked how to write the hash. Domain separators, `CREATE2` addresses, order hashes, and storage
  that is addressed by hand (`ownershipHandoverExpiresAt`) are of this kind.
- **Most "endings that cannot be written" were divisions.** Solidity fails where the EVM gives zero, also
  in `unchecked`, so a quotient was refused unless the divisor was proven. A private `_div` in assembly is
  exact for all of them. It is the last thing that is tried: allowed at once, it made 34 bodies worse that
  were written with `/` before, because the code no longer had to look for the order of the conditions
  that proves the divisor.
- **`SIGNEXTEND` from byte 31 on changes nothing.** The first version made some word of that. A test with
  every kind of operand found it, no contract did.
- Yield: 18,960 -> 19,219 bodies on dev, 19,693 -> 20,023 on the holdout, 6,571 -> 7,413 on generated
  contracts. None is lost or changed. All changed skeletons compile, and no new body gives another result
  than the original code. With `/` and `%` in place of the helpers, that comparison fails 18 of 18 times.
- **A packed number is as wide as its type.** `abi.encodePacked(x)` hashes three bytes of an `int24`, and
  code that hashes the word needs `uint256(int256(x))`. No contract showed the mistake, a broken rule did.
- **An empty body in a test is a limit, not a truth.** Three functions that divide by anything and the
  elements of a `uint8[]` had one. The tests demand their exact bodies now, after running them.
- Tried and found nothing: 2,322 nested programs (up to 65,000 bytes) do not overflow a stack of 64 KiB
  in the emitter. The control, a function that uses 1,500 KiB, aborts on 1 MiB.
- Limit: up to 512 bytes at once, six pieces per word, and nothing whose size or content depends on an
  argument of any length, such as `keccak256(data)`.
- Evidence: `work/re-emit-static-calls`, `tests/pieced_bodies.rs`

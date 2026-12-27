# Count the accesses that nothing explains

**Tried:** list every `SLOAD` and `SSTORE` that is reached and whose slot is unknown in every state, and sort them by
how their block computes the slot. This needs neither an ABI nor a storage layout.

**Result:** 1,920 of 251,496 accesses in 256 of 3,755 contracts of the dev set. Most of them cannot be known: libraries that
get the slot in the call data, slots that assembly hashes from an owner and a seed, the end of an array, and code
behind the last function. One cause was ours: **a slot that the contract computes from a hash.**

`keccak256(abi.encode(uint256(keccak256("example.main")) - 1)) & ~bytes32(uint256(0xff))` is how ERC-7201 defines the place
of a struct. solc never folds the hash of an `abi.encode`, also not for a `constant`, with or without optimizer. We took
the inner hash for the address of an array and lost it at the `AND`: 0 of 75 builds reported any storage.

**The rule:** a hash of constants is a constant. The address of an element keeps that number for as long as nothing was
added to it, and subtracting or masking uses it. No compiler does either to the address of an element.

**What the random programs added:** `hash - 1` was reported as an element of the mapping, because solc subtracts by
adding a negative number. It lies in front of the variable. `a[i - 1]` can end with the same addition, so what
matters is whether an index was added before.

**Why no score had shown it:** layouts do not list structs in namespaces, and a contract that reports no storage
looks like one that has none.

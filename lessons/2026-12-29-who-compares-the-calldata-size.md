# 2026-12-29: who compares the size of the calldata decides what it proves

**Area:** `ir/params.rs`, number of parameters

## What happened

The number of parameters was taken from the first comparison of `CALLDATASIZE`. That is right for a decoder, which
rejects calldata that is too short for all of them. The decoder of solc before 0.5 compares nothing, though, and many
tokens of that time do so in the source, against addresses that are too short:

```solidity
modifier onlyPayloadSize(uint256 size) { require(msg.data.length >= size + 4); _; }
```

`transferFrom(address,address,uint256)` with `onlyPayloadSize(2 * 32)` became `(address,address)`. All three parameters
were loaded in front of the comparison, and the list was cut off behind the second one.

- **First idea:** what is loaded before the comparison counts in any case. It repairs the same functions. But it counts
  what any path has loaded, also one in front of the dispatcher that never gets to the function.
- **Second idea:** ask only the path that compares. On dev, two functions from Solar changed as well, both for the
  better. That was luck. Solar's decoder loads a parameter before it compares the size (109 functions on dev), so there
  the comparison behind a load is exact. The rule is for solc now, whose decoder compares first or not at all.

- **What was still wrong (found in review):** the source of a `fallback` can compare the size before it loads anything,
  so the order made it a decoder. The form does not. Every decoder of solc takes the 4 bytes of the selector off first
  (`calldatasize - 4 < 32`), and the source compares `msg.data.length` itself (`calldatasize < 36`).
- **And once it is known that a function has no decoder,** the rules about decoders must not be used for it. Two tokens
  on dev answer `isApprovedForAll(address,address)` in their `fallback`. It was called `(uint256,uint256)`, because the
  decoder of the other functions rejects a wrong address, and here the upper bits were only cleared.

## What to do

- The same instruction is an equation in a decoder and a lower bound in the source. Find out first who wrote it.
- If a rule improves something that it was not written for, trace one case. Here the reason was wrong, and the rule would
  have made other lists from Solar too long.
- Check each compiler on its own before a rule relies on an order of instructions. The form of an instruction is the
  better evidence, if only one of the two writers uses it.
- A fact about the whole contract (its ABI coder, its version) says nothing about a function that decodes on its own.

# 2026-12-28: what a decoder asks for tells more than what it loads

**Context:** parameter types (`ir/params.rs`). ABI coder v2 of solc checks every parameter that is narrower than a word, so one
that is never read must use all bits. But a struct or an array of constant size that stays in the calldata is not decoded, and
nobody checks a member that the function does not use.

**The old rule was a guess:** a word that is never read was a `uint256` if both of its neighbours are read, and unknown
otherwise. It was wrong in both directions. `uint24 fee` in the middle of a struct became a `uint256`, and two unused `uint256`
next to each other stayed open, as in `onERC1155Received(address,address,uint256,uint256,bytes)`.

**What the code says:** solc asks for the room of each struct (`calldatasize - start < size`) and of each array
(`end > calldatasize`) on its own. The run saw all of these comparisons and only kept the first one, the size of all parameters.
So a word inside of such a room is unknown, and one outside of all of them has all bits.

**The limit:** if one struct is all there is, its room is the size of all parameters. The optimizer sees that it has compared
this before and drops the second comparison. With solc 0.8.28 and via-IR, `f(P calldata s) { z = s.b; }` with
`struct P { address a; uint256 b; uint256 c; }` and `f(uint256, uint256 b, uint256) { z = b; }` are the same bytes. So no rule
can tell them apart, and the unread words stay unknown as long as nothing shows that there is more than one struct. In the
probe this only concerns optimized via-IR code: other builds still load a `uint256` that nobody uses.

**What to take along:** before guessing from the values around a gap, look for an instruction that was seen and thrown away.

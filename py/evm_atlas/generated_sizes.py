"""Random contracts whose functions do something else at certain sizes, or for data at certain places.

A function body that is right for a few lengths can be wrong at others: where two lengths have to be
equal, at one size of all calldata, for a long text in storage, or if a call returns more than usual.
The same holds for the place of a text or a list in the calldata, which the caller chooses as well.
Nothing in a skeleton says so, and whoever hides something hides it there.

So each function here has one such condition, and next to it is the same function without it. An engine
that writes the same body for both overlooked the condition, and `behavior-eval` has to notice that. If
only the plain one has a body, the engine knew what it could not tell.
"""

from __future__ import annotations

import random
from typing import Any

from .arguments import LONGEST

OLDEST_SIZED = (0, 7, 0)
_DYNAMIC = ("bytes", "bytes", "string", "uint256[]", "address[]")
_TURNS = (1, 3, 4, 20, 31, 32, 33, 40, 64, 65, 96, 100, 128, 200, 256, 1000)
# Lists are made up to a length of 256, so these are the ones that they can have and exceed.
_TURNS_OF_LISTS = tuple(turn for turn in _TURNS if turn < LONGEST["list"])
_ASK = '(bool done, bytes memory said) = target.staticcall(abi.encodeWithSignature("value()"));'


class SizeGenerator:
    """Builds one contract. `source` and `storage_truth` are those of `generated._Generator`."""

    def __init__(self, rng: random.Random, functions: int = 6) -> None:
        self.rng = rng
        self.functions = [self._pair(number) for number in range(functions)]

    def _condition(
        self, lengths: dict[str, bool], words: list[str], size: str, offsets: list[int], head: int
    ) -> tuple[str, str]:
        """Return the kind of a random condition, and an expression for it that can be true and false.

        `lengths` says which of them are those of lists. `offsets` is where the offsets of all texts and
        lists are in the calldata, and `head` the size of what stands in front of the first.
        """
        rng = self.rng

        def turn_of(length: str) -> int:
            return rng.choice(_TURNS_OF_LISTS if lengths[length] else _TURNS)

        at = rng.choice(list(lengths))
        turn, any_turn = turn_of(at), rng.choice(_TURNS)
        found = {
            "exact": f"{at} == {turn}",
            "order": f"{at} {rng.choice(('<', '<=', '>', '>='))} {turn}",
            "modulo": f"{at} % 32 == {rng.choice((0, turn % 32))}",
            "product": f"{at} * 32 {rng.choice(('<', '>'))} {32 * turn + 7}",
            "calldata": f"msg.data.length {rng.choice(('==', '>'))} {size} + {any_turn + 1}",
            "stored": f"bytes(text).length {rng.choice(('==', '<', '>'))} {any_turn}",
            "answer": f"said.length {rng.choice(('==', '<', '>'))} {any_turn}",
        }
        first, *others = (f"_word({at})" for at in offsets)
        found["place"] = f"{first} {rng.choice(('==', '!=', '<=', '>'))} {head}"
        found["inside"] = f"{first} < {head}"  # which is in front of all data
        found["further"] = f"{first} == {head + rng.choice((1, 32, 64, 100, 320))}"
        if others:
            later = rng.choice(others)
            found["shared"] = f"{first} == {later}"
            found["swapped"] = f"{first} > {later}"
        if words:
            found["counted"] = f"{rng.choice(words)} == {at}"
        if len(lengths) > 1:
            one, two = rng.sample(list(lengths), 2)
            # Where both have to be the same, the shorter one decides.
            shorter = turn_of(one if lengths[one] else two)
            found["alike"] = f"{one} == {two}"
            found["joined"] = f"_both({one}, {turn_of(one)}, {two}, {turn_of(two)})"
            found["sum"] = f"{one} + {two} {rng.choice(('<=', '>'))} {shorter}"
            found["then"] = f"{one} == {two} && {one} == {shorter}"
            found["chain"] = f"_both({one}, {two}, {two}, {next(iter(lengths))})"
        kind = rng.choice(sorted(found))
        return kind, found[kind]

    def _pair(self, number: int) -> str:
        """Return a function with a condition on sizes, and the same one without it."""
        rng = self.rng
        kinds = [rng.choice(_DYNAMIC) for _ in range(rng.randint(1, 3))]
        kinds += [rng.choice(("uint256", "address")) for _ in range(rng.randint(0, 2))]
        rng.shuffle(kinds)
        named = [(kind, f"a{at}") for at, kind in enumerate(kinds)]
        lengths = {
            f"bytes({name}).length" if kind == "string" else f"{name}.length": kind.endswith("[]")
            for kind, name in named
            if kind in _DYNAMIC
        }
        words = [name for kind, name in named if kind == "uint256"]
        # What the arguments take is their heads, the lengths, and what is rounded up to whole words.
        size = str(4 + 32 * (len(kinds) + len(lengths)))
        offsets = [4 + 32 * at for at, (kind, _) in enumerate(named) if kind in _DYNAMIC]
        kind, condition = self._condition(lengths, words, size, offsets, 32 * len(kinds))
        value = rng.choice([*words, *lengths, "7"])
        effect = rng.choice(
            (
                f'require({condition}, "size");',
                f"if ({condition}) owner = msg.sender;",
                f"if ({condition}) return 77;",
            )
        )
        rest = f"counter += {value} & 0xff; return {value};" if rng.random() < 0.4 else ""
        rest = rest or f"return {value};"
        declared = [f"{k}{' calldata' * (k in _DYNAMIC)} {name}" for k, name in named]
        if kind == "answer":
            declared.append("address target")
            effect, rest = f"{_ASK} {effect}", f'require(done, "asked"); {rest}'
        plain = _ASK if kind == "answer" else ""
        name = f"{kind}{number}_{rng.getrandbits(32):x}"
        return "\n".join(
            f"function {prefix}_{name}({', '.join(declared)}) external{_level(body)}"
            f" returns (uint256) {{ {body} }}"
            for prefix, body in (("odd", f"{effect} {rest}"), ("plain", f"{plain} {rest}"))
        )

    def source(self) -> str:
        code = "\n".join(self.functions)
        declared = [
            f"{kind} internal {name};"
            for kind, name in (("address", "owner"), ("uint256", "counter"), ("string", "text"))
            if name in code
        ]
        self.rng.shuffle(declared)
        if "text" in code:
            code += "\nfunction setText(string calldata a) external { text = a; }"
        if "_word(" in code:
            code += (
                "\nfunction _word(uint256 at) internal pure"
                " returns (uint256 r) { assembly { r := calldataload(at) } }"
            )
        if "_both(" in code:
            code += (
                "\nfunction _both(uint256 a, uint256 b, uint256 c, uint256 d) internal pure"
                " returns (bool r) { assembly { r := and(eq(a, b), eq(c, d)) } }"
            )
        return "\n".join(["pragma solidity >=0.7.0;", "contract Generated {", *declared, code, "}"])

    def storage_truth(self, layout: Any, _: Any) -> Any:
        """Every variable is written, and the contract uses no other slot."""
        if not isinstance(layout, dict):
            return layout
        entries = [{**entry, "written": True} for entry in layout["storage"]]
        types = dict(layout["types"] or {})
        return {"storage": entries, "types": types, "namespaces": [], "exact": True}


def _level(body: str) -> str:
    """Return the strictest mutability that solc accepts for the body."""
    if "owner =" in body or "counter +=" in body:
        return ""
    return " view" if "(text)" in body or "staticcall" in body else " pure"

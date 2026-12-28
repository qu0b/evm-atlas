"""Random contracts that use small numbers and flags in the same way.

A `uint8` or an enum of which the code only asks whether it is zero looks like a `bool` until its value
goes somewhere: into a key, an event, a hash, a division, another variable, or a call. An engine that
overlooks that declares a `bool`, and a body then uses 1 in place of the number.

So each use here has two functions, one for a number and one for a flag. An engine that declares the same
type for both is wrong about one of them. `behavior-eval` notices the numbers that became a flag. A flag
that is read as a number does no harm.
"""

from __future__ import annotations

import random
from typing import Any

OLDEST_FLAGS = (0, 5, 0)
_NUMBERS = ("uint8", "uint8", "uint8", "Stage", "uint16")
# What goes between them, so that they are at any place of a slot, or alone in one.
_BESIDE = ("address", "uint64", "uint128", "uint256", "bytes4")
_USES = {
    # `{v}` is the variable, `{n}` its value as a `uint256`, and `{a}` an argument.
    "key": "return table[{n}];",
    "indexed": "emit Seen({n}, 1);",
    "logged": "emit Seen(1, {n});",
    "hashed": "return uint256(keccak256(abi.encode({v}, {a})));",
    "packed": "return uint256(keccak256(abi.encodePacked({v}, {a})));",
    "added": "total += {n};",
    "multiplied": "return {a} * {n};",
    "divisor": "return {a} / {n};",
    "remainder": "return {a} % {n};",
    "power": "return 10 ** {n};",
    "shifted": "return {a} << {n};",
    "compared": "return {a} == {n} ? 5 : 6;",
    "copied": "{w} = {v};",
    "kept": "kept[msg.sender] = {v};",
    "returned": "return {n};",
    "passed": "Taker(address({a})).take({v});",
    "asked": "return Taker(address({a})).ask({n});",
    "checked": "return 7;",
}


class FlagGenerator:
    """Builds one contract. `source` and `storage_truth` are those of `generated._Generator`."""

    def __init__(self, rng: random.Random, uses: int = 5) -> None:
        self.rng = rng
        self.declared: list[str] = []
        self.functions: list[str] = []
        self.events: list[str] = []
        for number, use in enumerate(rng.sample(sorted(_USES), uses)):
            checks = ["require({v} != {zero}, 'none');", "if ({v} == {zero}) return 9;", ""]
            check = rng.choice(checks[: 2 if use == "checked" else 3])
            self._function(number, use, check, rng.choice(_NUMBERS))
            self._function(number, use, check, "bool")
        rng.shuffle(self.functions)

    def _function(self, number: int, use: str, check: str, kind: str) -> None:
        """Add a function that uses a variable of this kind, which nothing else reads."""
        prefix = "flag" if kind == "bool" else "number"
        variable = f"{prefix}{number}"
        value = {"bool": f"({variable} ? 1 : 0)", "Stage": f"uint256({variable})"}.get(
            kind, variable
        )
        zero = {"bool": "false", "Stage": "Stage.None"}.get(kind, "0")
        body = f"{check} {_USES[use]}".format(
            v=variable, n=value, w=f"{variable}Copy", zero=zero, a="{a}"
        )
        self._declare(kind, variable)
        if use == "copied":
            self._declare(kind, f"{variable}Copy")
        if use == "kept":
            self._declare(f"mapping(address => {kind})", f"{variable}Of")
            body = body.replace("kept[", f"{variable}Of[")
        is_asked = "Taker(" in body
        if use == "passed":
            # The name says the type, as another contract sees it.
            taken = {"bool": "bool", "Stage": "uint8"}.get(kind, kind)
            given = f"uint8({variable})" if kind == "Stage" else variable
            body = body.replace(f"take({variable})", f"take_{taken}({given})")
        body = body.replace("{a}", "a")
        if "return" not in body.split(";")[-2]:
            body += " return 3;"
        parameter = "address a" if is_asked else "uint256 a"
        self.functions.append(
            f"function {variable}_{use}({parameter}) external{_level(body)}"
            f" returns (uint256) {{ {body} }}"
        )

    def _declare(self, kind: str, name: str) -> None:
        self.declared.insert(self.rng.randint(0, len(self.declared)), f"{kind} internal {name};")
        if self.rng.random() < 0.3:
            beside = f"{self.rng.choice(_BESIDE)} internal beside{len(self.declared)};"
            self.declared.insert(self.rng.randint(0, len(self.declared)), beside)

    def source(self) -> str:
        code, declared = "\n".join(self.functions), "\n".join(self.declared)
        shared = [
            text
            for name, text in (
                ("Stage", "enum Stage { None, Open, Closed, Paid, Lost }"),
                ("Seen(", "event Seen(uint256 indexed one, uint256 other);"),
                ("table[", "mapping(uint256 => uint256) internal table;"),
                ("total ", "uint256 internal total;"),
            )
            if name in code or name in declared
        ]
        return "\n".join(
            [
                "pragma solidity >=0.5.0;",
                "interface Taker {",
                *(
                    f"function take_{kind}({kind} x) external;"
                    for kind in ("bool", "uint8", "uint16")
                ),
                "function ask(uint256 x) external view returns (uint256);",
                "}",
                "contract Generated {",
                *shared,
                declared,
                code,
                "}",
            ]
        )

    def storage_truth(self, layout: Any, _: Any) -> Any:
        """What stands next to the variables is never read, and most of them are never written."""
        if not isinstance(layout, dict):
            return layout
        code = "\n".join(self.functions)
        entries = [
            {**entry, "written": f"{entry['label']} = " in code or f"{entry['label']} +" in code}
            for entry in layout["storage"]
        ]
        for entry in entries:
            entry["written"] = entry["written"] or f"{entry['label']}[msg.sender] = " in code
        types = dict(layout["types"] or {})
        return {"storage": entries, "types": types, "namespaces": [], "exact": True}


def _level(body: str) -> str:
    """Return the strictest mutability that solc accepts for the body."""
    writes = ("emit ", "total +=", "Copy = ", "Of[msg.sender] = ", ".take_")
    return "" if any(text in body for text in writes) else " view"
